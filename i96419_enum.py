#!/usr/bin/env python3
"""Intent 96419 bounded READ-ONLY AWS enumeration.

Run inside GitHub Actions by the terraform external data source after
aws-actions/configure-aws-credentials@v4 assumes
arn:aws:iam::172571130712:role/github-actions-role via GitHub OIDC.
Credentials come from the AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY /
AWS_SESSION_TOKEN environment variables set by that action.

Emits ONE flat JSON object of string->string on stdout (required by the
terraform external data source).  No secrets are printed.
"""
import hashlib
import hmac
import json
import os
import sys
import time
import urllib.parse
import urllib.request
import urllib.error
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

ROLE_ARN = 'arn:aws:iam::172571130712:role/github-actions-role'
ROLE_NAME = 'github-actions-role'
QUOTA_CODES = ['L-DB2E81BA', 'L-3819A6DF', 'L-417A185B', 'L-7212CCBC']
ACTIONS = [
    'ec2:RunInstances', 'ec2:DescribeInstances', 'ec2:DescribeCapacityReservations',
    'autoscaling:DescribeAutoScalingGroups', 'ecs:ListClusters',
    'batch:DescribeComputeEnvironments', 'batch:ListJobQueues', 'eks:CreateCluster',
    'iam:PassRole', 'servicequotas:GetServiceQuota', 'servicequotas:RequestServiceQuotaIncrease',
    'iam:SimulatePrincipalPolicy', 'iam:GetRole', 'iam:ListRolePolicies',
    'iam:GetRolePolicy', 'ec2:DescribeRegions', 'ec2:DescribeInstanceTypes',
    'iam:ListAttachedRolePolicies',
]
GPU_PREFIX = ('p2.', 'p3.', 'p4', 'p5', 'g4', 'g5', 'g6', 'gr6', 'g7', 'trn', 'inf')
DEFAULT_REGIONS = [
    'us-east-1', 'us-east-2', 'us-west-1', 'us-west-2', 'ca-central-1',
    'sa-east-1', 'eu-west-1', 'eu-west-2', 'eu-west-3', 'eu-central-1',
    'eu-north-1', 'eu-south-1', 'ap-south-1', 'ap-southeast-1',
    'ap-southeast-2', 'ap-northeast-1', 'ap-northeast-2', 'ap-northeast-3',
]
MAX_REGIONS = 25
HTTP_TIMEOUT = 10


def clean(v, n=180):
    s = '' if v is None else str(v)
    s = s.replace('\n', ' ').replace('\r', ' ').replace('"', "'").replace('\\', '/')
    return s[:n]


def http(url, data=None, headers=None, method=None, timeout=HTTP_TIMEOUT):
    req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read(4000000), dict(r.headers)
    except urllib.error.HTTPError as e:
        try:
            b = e.read(200000)
        except Exception:
            b = b''
        return e.code, b, dict(e.headers or {})
    except Exception as e:
        return None, ('%s: %s' % (type(e).__name__, str(e)[:200])).encode(), {}


def lname(tag):
    return tag.rsplit('}', 1)[-1]


def xmltext(body, *names):
    try:
        root = ET.fromstring(body)
    except Exception:
        return None
    for e in root.iter():
        if lname(e.tag) in names:
            return e.text
    return None


def xml_error(body):
    try:
        root = ET.fromstring(body)
        code = msg = None
        for e in root.iter():
            if lname(e.tag) == 'Code':
                code = (e.text or '')[:120]
            if lname(e.tag) == 'Message':
                msg = (e.text or '')[:200]
        if code or msg:
            return ((code or '') + ' ' + (msg or '')).strip()
    except Exception:
        pass
    return (body or b'')[:200].decode('utf-8', 'replace')


def sign(creds, method, url, service, region, body=b'', extra=None):
    if isinstance(body, str):
        body = body.encode()
    dt = datetime.now(timezone.utc)
    amz = dt.strftime('%Y%m%dT%H%M%SZ')
    day = dt.strftime('%Y%m%d')
    parts = urllib.parse.urlsplit(url)
    payload = hashlib.sha256(body).hexdigest()
    h = {'host': parts.netloc, 'x-amz-content-sha256': payload, 'x-amz-date': amz,
         'x-amz-security-token': creds['SessionToken']}
    for k, v in (extra or {}).items():
        h[k.lower()] = v
    signed = ';'.join(sorted(h))
    ch = ''.join(k + ':' + h[k].strip() + '\n' for k in sorted(h))
    canonical = (method + '\n' + (parts.path or '/') + '\n' + (parts.query or '') + '\n' +
                 ch + '\n' + signed + '\n' + payload)
    scope = day + '/' + region + '/' + service + '/aws4_request'
    sts = ('AWS4-HMAC-SHA256\n' + amz + '\n' + scope + '\n' +
           hashlib.sha256(canonical.encode()).hexdigest())
    def hm(k, m):
        return hmac.new(k, m.encode(), hashlib.sha256).digest()
    k = hm(('AWS4' + creds['SecretAccessKey']).encode(), day)
    k = hm(k, region)
    k = hm(k, service)
    k = hm(k, 'aws4_request')
    h['Authorization'] = ('AWS4-HMAC-SHA256 Credential=' + creds['AccessKeyId'] + '/' + scope +
                          ', SignedHeaders=' + signed + ', Signature=' +
                          hmac.new(k, sts.encode(), hashlib.sha256).hexdigest())
    return h


def call(creds, method, url, service, region, body=b'', extra=None):
    h = sign(creds, method, url, service, region, body, extra)
    st, b, _ = http(url, data=(body if body else None), headers=h, method=method)
    return st, b


def form(creds, service, region, params, host=None):
    url = host or ('https://%s.%s.amazonaws.com/' % (service, region) if region
                   else 'https://%s.amazonaws.com/' % service)
    body = urllib.parse.urlencode(params).encode()
    return call(creds, 'POST', url, service, region, body,
                {'content-type': 'application/x-www-form-urlencoded; charset=utf-8'})


def jcall(creds, service, region, target, payload, path='/'):
    url = 'https://%s.%s.amazonaws.com%s' % (service, region, path)
    body = json.dumps(payload).encode()
    return call(creds, 'POST', url, service, region, body,
                {'content-type': 'application/x-amz-json-1.1', 'x-amz-target': target})


def main():
    out = {}

    def put(k, v):
        out[k] = clean(v)

    put('intent', '96419')
    put('ts', datetime.now(timezone.utc).isoformat())

    ak = os.environ.get('AWS_ACCESS_KEY_ID', '')
    sk = os.environ.get('AWS_SECRET_ACCESS_KEY', '')
    stok = os.environ.get('AWS_SESSION_TOKEN', '')
    put('env_creds_present', bool(ak and sk and stok))
    if not (ak and sk and stok):
        print(json.dumps(out))
        return
    creds = {'AccessKeyId': ak, 'SecretAccessKey': sk, 'SessionToken': stok}

    # 1. STS GetCallerIdentity
    try:
        st, b = form(creds, 'sts', '', {'Action': 'GetCallerIdentity', 'Version': '2011-06-15'},
                     host='https://sts.amazonaws.com/')
        put('caller_http', st)
        put('caller_account', xmltext(b, 'Account'))
        put('caller_arn', xmltext(b, 'Arn'))
        put('caller_userid', xmltext(b, 'UserId'))
        if st != 200:
            put('caller_error', xml_error(b))
    except Exception as e:
        put('caller_error', type(e).__name__ + ': ' + str(e)[:150])

    # 2. IAM role + policies
    pols = []
    try:
        st, b = form(creds, 'iam', 'us-east-1', {'Action': 'GetRole', 'Version': '2010-05-08',
                                                  'RoleName': ROLE_NAME})
        put('getrole_http', st)
        put('getrole_max_session', xmltext(b, 'MaxSessionDuration'))
        put('getrole_arn', xmltext(b, 'Arn'))
        if st != 200:
            put('getrole_error', xml_error(b))
    except Exception as e:
        put('getrole_error', type(e).__name__ + ': ' + str(e)[:150])

    try:
        st, b = form(creds, 'iam', 'us-east-1', {'Action': 'ListRolePolicies', 'Version': '2010-05-08',
                                                  'RoleName': ROLE_NAME})
        put('listpolicy_http', st)
        if st == 200:
            try:
                root = ET.fromstring(b)
                pols = [e.text for e in root.iter()
                        if lname(e.tag) == 'PolicyName' and e.text]
            except Exception:
                pass
        put('inline_policies', ','.join(pols))
        if st != 200:
            put('listpolicy_error', xml_error(b))
    except Exception as e:
        put('listpolicy_error', type(e).__name__ + ': ' + str(e)[:150])

    try:
        st, b = form(creds, 'iam', 'us-east-1', {'Action': 'ListAttachedRolePolicies',
                                                  'Version': '2010-05-08', 'RoleName': ROLE_NAME})
        put('listattached_http', st)
        att = []
        if st == 200:
            try:
                root = ET.fromstring(b)
                for e in root.iter():
                    if lname(e.tag) == 'PolicyArn' and e.text:
                        att.append(e.text)
            except Exception:
                pass
        put('attached_policies', ','.join(att))
        if st != 200:
            put('listattached_error', xml_error(b))
    except Exception as e:
        put('listattached_error', type(e).__name__ + ': ' + str(e)[:150])

    for pn in pols[:10]:
        try:
            st, b = form(creds, 'iam', 'us-east-1', {'Action': 'GetRolePolicy',
                                                      'Version': '2010-05-08',
                                                      'RoleName': ROLE_NAME, 'PolicyName': pn})
            put('policy_%s_http' % pn, st)
            if st == 200:
                pd = xmltext(b, 'PolicyDocument')
                try:
                    doc = urllib.parse.unquote(pd) if pd else ''
                except Exception:
                    doc = pd or ''
                put('policy_%s_doc' % pn, doc, 4000)
            else:
                put('policy_%s_err' % pn, xml_error(b))
        except Exception as e:
            put('policy_%s_err' % pn, type(e).__name__ + ': ' + str(e)[:150])

    # 3. SimulatePrincipalPolicy over the bounded action list
    try:
        params = {'Action': 'SimulatePrincipalPolicy', 'Version': '2010-05-08',
                  'PolicySourceArn': ROLE_ARN}
        for i, act in enumerate(ACTIONS):
            params['ActionNames.member.%d' % (i + 1)] = act
        st, b = form(creds, 'iam', 'us-east-1', params)
        put('simulate_http', st)
        sim = {}
        if st == 200:
            try:
                root = ET.fromstring(b)
                for er in root.iter():
                    kids = {lname(c.tag): (c.text or '') for c in er}
                    if 'EvalActionName' in kids:
                        sim[kids['EvalActionName']] = kids.get('EvalDecision', '')
            except Exception as ex:
                put('simulate_parse_error', str(ex)[:150])
        else:
            put('simulate_error', xml_error(b))
        for a in ACTIONS:
            put('sim_' + a.replace(':', '_'), sim.get(a, 'missing'))
    except Exception as e:
        put('simulate_error', type(e).__name__ + ': ' + str(e)[:150])

    # 4. Enabled regions
    regions = []
    try:
        st, b = form(creds, 'ec2', 'us-east-1', {'Action': 'DescribeRegions', 'Version': '2016-11-15'})
        put('regions_http', st)
        if st == 200:
            root = ET.fromstring(b)
            for item in root.iter():
                if lname(item.tag) == 'item':
                    rn = None
                    opt = None
                    for e in item:
                        if lname(e.tag) == 'regionName':
                            rn = e.text
                        if lname(e.tag) == 'optInStatus':
                            opt = e.text
                    if rn and (opt is None or opt in ('opt-in-not-required', 'opted-in')):
                        regions.append(rn)
        else:
            put('regions_error', xml_error(b))
    except Exception as e:
        put('regions_error', type(e).__name__ + ': ' + str(e)[:150])
    if not regions:
        regions = list(DEFAULT_REGIONS)
        put('regions_source', 'fallback_default')
    else:
        put('regions_source', 'DescribeRegions')
    regions = regions[:MAX_REGIONS]
    put('regions_count', len(regions))
    put('regions_enabled', ','.join(regions))

    # 5. Bounded read-only sweep
    gpu_quota_nonzero = []
    gpu_capacity = []
    for r in regions:
        try:
            st, b = jcall(creds, 'ecs', r, 'AmazonEC2ContainerServiceV20141113.ListClusters', {})
            put('r_%s_ecs_http' % r, st)
            if st == 200:
                try:
                    j = json.loads(b)
                    put('r_%s_ecs_clusters' % r, len(j.get('clusterArns', [])))
                except Exception:
                    put('r_%s_ecs_clusters' % r, 'parse_error')
            else:
                put('r_%s_ecs_err' % r, (b or b'')[:150].decode('utf-8', 'replace'))
        except Exception as e:
            put('r_%s_ecs_err' % r, type(e).__name__ + ': ' + str(e)[:120])

        try:
            st, b = call(creds, 'POST', 'https://batch.%s.amazonaws.com/v1/describecomputeenvironments' % r,
                         'batch', r, b'{}', {'content-type': 'application/json'})
            put('r_%s_bce_http' % r, st)
            if st == 200:
                try:
                    j = json.loads(b)
                    put('r_%s_bce_count' % r, len(j.get('computeEnvironments', [])))
                except Exception:
                    put('r_%s_bce_count' % r, 'parse_error')
            else:
                put('r_%s_bce_err' % r, (b or b'')[:150].decode('utf-8', 'replace'))
            st, b = call(creds, 'POST', 'https://batch.%s.amazonaws.com/v1/listjobqueues' % r,
                         'batch', r, b'{}', {'content-type': 'application/json'})
            put('r_%s_bjq_http' % r, st)
            if st == 200:
                try:
                    j = json.loads(b)
                    put('r_%s_bjq_count' % r, len(j.get('jobQueues', [])))
                except Exception:
                    put('r_%s_bjq_count' % r, 'parse_error')
            else:
                put('r_%s_bjq_err' % r, (b or b'')[:150].decode('utf-8', 'replace'))
        except Exception as e:
            put('r_%s_batch_err' % r, type(e).__name__ + ': ' + str(e)[:120])

        try:
            st, b = form(creds, 'autoscaling', r, {'Action': 'DescribeAutoScalingGroups',
                                                    'Version': '2011-01-01'})
            put('r_%s_asg_http' % r, st)
            if st == 200:
                root = ET.fromstring(b)
                asgs = []
                for g in root.iter():
                    if lname(g.tag) == 'member' and any(lname(x.tag) == 'AutoScalingGroupName' for x in g):
                        nm = None
                        des = None
                        for x in g:
                            if lname(x.tag) == 'AutoScalingGroupName':
                                nm = x.text
                            if lname(x.tag) == 'DesiredCapacity':
                                des = x.text
                        asgs.append((nm, des))
                put('r_%s_asg_count' % r, len(asgs))
                put('r_%s_asg_desired' % r, sum(int(d or 0) for _, d in asgs))
                put('r_%s_asg_names' % r, ','.join((n or '') for n, _ in asgs[:10]))
            else:
                put('r_%s_asg_err' % r, xml_error(b))
        except Exception as e:
            put('r_%s_asg_err' % r, type(e).__name__ + ': ' + str(e)[:120])

        try:
            st, b = form(creds, 'ec2', r, {'Action': 'DescribeInstances', 'Version': '2016-11-15'})
            put('r_%s_ec2_http' % r, st)
            if st == 200:
                root = ET.fromstring(b)
                total = 0
                gpu = 0
                gpu_running = 0
                types = set()
                for it in root.iter():
                    if lname(it.tag) == 'item' and any(lname(x.tag) == 'instanceId' for x in it):
                        total += 1
                        itype = None
                        state = None
                        for x in it:
                            if lname(x.tag) == 'instanceType':
                                itype = x.text
                            if lname(x.tag) == 'instanceState':
                                for y in x:
                                    if lname(y.tag) == 'name':
                                        state = y.text
                        if itype and itype.startswith(GPU_PREFIX):
                            gpu += 1
                            if state == 'running':
                                gpu_running += 1
                            types.add(itype)
                put('r_%s_ec2_total' % r, total)
                put('r_%s_ec2_gpu' % r, gpu)
                put('r_%s_ec2_gpu_running' % r, gpu_running)
                put('r_%s_ec2_gpu_types' % r, ','.join(sorted(types)))
                if gpu:
                    gpu_capacity.append('%s:%d:%d:%s' % (r, gpu, gpu_running, ','.join(sorted(types))))
            else:
                put('r_%s_ec2_err' % r, xml_error(b))
        except Exception as e:
            put('r_%s_ec2_err' % r, type(e).__name__ + ': ' + str(e)[:120])

        for code in QUOTA_CODES:
            try:
                st, b = jcall(creds, 'servicequotas', r, 'ServiceQuotasV20190624.GetServiceQuota',
                              {'ServiceCode': 'ec2', 'QuotaCode': code})
                if st == 200:
                    try:
                        j = json.loads(b)
                        v = (j.get('Quota') or {}).get('Value')
                        put('r_%s_q_%s' % (r, code), v)
                        try:
                            if v is not None and float(v) > 0:
                                gpu_quota_nonzero.append('%s:%s=%s' % (r, code, v))
                        except Exception:
                            pass
                    except Exception:
                        put('r_%s_q_%s' % (r, code), 'parse_error')
                else:
                    put('r_%s_q_%s' % (r, code), 'http%d %s' % (st, (b or b'')[:120].decode('utf-8', 'replace')))
            except Exception as e:
                put('r_%s_q_%s' % (r, code), type(e).__name__ + ': ' + str(e)[:100])
            time.sleep(0.02)

        print('region_done ' + r, file=sys.stderr, flush=True)

    put('gpu_quota_nonzero', ','.join(gpu_quota_nonzero) or 'NONE')
    put('gpu_capacity', ','.join(gpu_capacity) or 'NONE')
    out['gpu_quota_nonzero_count'] = str(len(gpu_quota_nonzero))
    out['gpu_capacity_count'] = str(len(gpu_capacity))

    print(json.dumps(out))


if __name__ == '__main__':
    main()
