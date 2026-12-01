#!/usr/bin/env python3
"""Synthetic qualification only. No official authority, no account, no secrets.

This probes a possible admission-ticket design, NOT the product BrokerLatch.
A pre-issued immutable ticket remains ACTIVE independently of runner storage.
Loss injections are controlled: before dispatch, and after actual publication.
No automatic release, no cancellation, no real financial operation.
"""
from base64 import b64decode, b64encode
from hashlib import sha1, sha256
import json
import os
import re
import sys
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, Request, build_opener

REPO = 'fshdghrmani/api13-authority-sandbox'
REPO_ID = 1479650813
BASE = '767be336157689f5512cd4da5e2698636a052825'
BRANCH = 'qualification/post806-live'
PATH = 'api13-qualification/post806/record.json'
CASES = ('claim-unknown', 'late-effect')
ROLES = ('state', 'journal', 'ticket')
MUTATION = 'mutation Qualify($input: UpdateRefsInput!) { updateRefs(input:$input) { clientMutationId } }'


def need(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')


def digest(raw):
    return sha256(raw).hexdigest()


def oid(raw):
    return sha1(f'blob {len(raw)}\0'.encode('ascii') + raw).hexdigest()


def pin(value):
    need(type(value) is str and re.fullmatch('[0-9a-f]{40}', value) is not None, 'invalid Git OID')
    return value


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class API:
    def __init__(self):
        token = os.environ.pop('QUAL_TOKEN')
        need(bool(token), 'missing job token')
        self.opener = build_opener(NoRedirect())
        self.headers = {'Authorization': 'Bearer ' + token, 'Accept': 'application/vnd.github+json',
                        'X-GitHub-Api-Version': '2022-11-28', 'Content-Type': 'application/json',
                        'User-Agent': 'API13-synthetic-qualification/1'}
        self.root = '/repos/' + REPO
        r = self.get('')
        need(r.get('id') == REPO_ID and r.get('private') is True and r.get('full_name') == REPO,
             'wrong registered private sandbox')
        self.node = r['node_id']

    def request(self, path, body=None):
        need(path == '/graphql' or path == self.root or path.startswith(self.root + '/git/'),
             'path outside sandbox Git API')
        req = Request('https://api.github.com' + path, data=None if body is None else canonical(body),
                      headers=self.headers, method='GET' if body is None else 'POST')
        try:
            with self.opener.open(req, timeout=15) as response:
                raw = response.read(2*1024*1024+1)
                need(len(raw) <= 2*1024*1024, 'provider response too large')
                return response.status, json.loads(raw)
        except HTTPError as exc:
            # Never emit provider body or credentials.
            return exc.code, {}

    def get(self, suffix):
        status, value = self.request(self.root + suffix)
        need(status == 200 and type(value) is dict, 'Git read failed HTTP ' + str(status))
        return value

    def post(self, suffix, body):
        status, value = self.request(self.root + suffix, body)
        need(status in (200, 201) and type(value) is dict, 'Git write failed HTTP ' + str(status))
        return value

    def head(self, case, role):
        branch = name(case, role)
        result = self.get('/git/ref/heads/' + branch)
        need(result['ref'] == 'refs/heads/' + branch and result['object']['type'] == 'commit', 'wrong ref')
        return pin(result['object']['sha']), result['node_id']

    def commit(self, commit):
        result = self.get('/git/commits/' + pin(commit))
        need(result['sha'] == commit, 'commit identity differs')
        return result

    def leaves(self, commit):
        tree = pin(self.commit(commit)['tree']['sha'])
        result = self.get('/git/trees/' + tree + '?recursive=1')
        need(result['sha'] == tree and result['truncated'] is False, 'invalid tree')
        leaves = {e['path']: (e['mode'], e['type'], e['sha']) for e in result['tree'] if e['type'] != 'tree'}
        need(len(leaves) == sum(e['type'] != 'tree' for e in result['tree']), 'duplicate tree path')
        return leaves

    def record(self, commit, expected, parent):
        raw = canonical(expected)
        need([p['sha'] for p in self.commit(commit)['parents']] == [parent], 'unexpected parent')
        leaves = self.leaves(commit)
        need(leaves == {**self.leaves(parent), PATH: ('100644', 'blob', oid(raw))}, 'unexpected tree changes')
        blob = self.get('/git/blobs/' + oid(raw))
        need(blob['sha'] == oid(raw) and blob['encoding'] == 'base64' and blob['size'] == len(raw)
             and b64decode(blob['content'].replace('\n', ''), validate=True) == raw, 'record bytes differ')
        return digest(raw)

    def stage(self, parent, record):
        raw = canonical(record)
        blob = self.post('/git/blobs', {'encoding': 'base64', 'content': b64encode(raw).decode('ascii')})
        need(blob['sha'] == oid(raw), 'blob mismatch')
        tree = self.post('/git/trees', {'base_tree': self.commit(parent)['tree']['sha'],
              'tree': [{'path': PATH, 'mode': '100644', 'type': 'blob', 'sha': blob['sha']}]})
        commit = pin(self.post('/git/commits', {'message': 'API13 synthetic POST806 qualification',
                                               'parents': [parent], 'tree': pin(tree['sha'])})['sha'])
        self.record(commit, record, parent)
        return commit

    def create(self, case, role, commit):
        branch = name(case, role)
        v = self.post('/git/refs', {'ref': 'refs/heads/' + branch, 'sha': pin(commit)})
        need(v['ref'] == 'refs/heads/' + branch and self.head(case, role)[0] == commit, 'ref creation differs')
        return self.head(case, role)[1]

    def cas(self, case, updates, expect_reject=False):
        need(set(updates) in ({'journal'}, {'state','journal'}), 'wrong ref mutation scope')
        refs = [{'name': 'refs/heads/' + name(case, role), 'beforeOid': pin(before),
                 'afterOid': pin(after), 'force': False} for role, (before, after) in sorted(updates.items())]
        need(all(r['beforeOid'] != r['afterOid'] for r in refs), 'non-advancing CAS')
        request_id = digest(canonical(refs))
        status, result = self.request('/graphql', {'query': MUTATION, 'variables': {'input': {
            'repositoryId': self.node, 'refUpdates': refs, 'clientMutationId': request_id}}})
        need(status == 200, 'GraphQL HTTP ' + str(status))
        if expect_reject:
            need(bool(result.get('errors')) and not (result.get('data') or {}).get('updateRefs'), 'stale CAS not rejected')
        else:
            need(not result.get('errors') and (result.get('data') or {}).get('updateRefs', {}).get('clientMutationId') == request_id,
                 'live atomic CAS not confirmed')


def name(case, role):
    need(case in CASES and role in ROLES, 'invalid synthetic branch role')
    return f'qualification/post806-run-{RUN}/{case}-{role}'


def row(case, role, phase, **extra):
    return {'schema': 'API13-SYNTHETIC-POST806-QUALIFICATION/1', 'scope': 'SYNTHETIC_ONLY',
            'run': RUN, 'case': case, 'role': role, 'phase': phase, **extra}


def intent(case, state, journal):
    return row(case, 'intent', 'PRE_ADMITTED', state=state, journal=journal, operation=case+'-A')


def ticket(case, state, journal):
    i = intent(case, state, journal)
    return row(case, 'ticket', 'ACTIVE', intent=i, intent_sha256=digest(canonical(i)), broker_job='broker_first')


def admitted(t, proposed, job):
    # This is a deliberately narrow qualification of a pre-issued ticket.
    # It is not the final product admission policy or a reconciliation verifier.
    need(t['phase'] == 'ACTIVE' and t['broker_job'] == job and t['intent'] == proposed
         and t['intent_sha256'] == digest(canonical(proposed)), 'durable ticket blocks new/restarted broker')


def emit(value):
    print(canonical(value).decode('ascii'), flush=True)


def prepare(api):
    manifest = {}
    for case in CASES:
        s = api.stage(BASE, row(case, 'state', 'INITIAL'))
        j = api.stage(BASE, row(case, 'journal', 'INITIAL'))
        t = api.stage(BASE, ticket(case,s,j))
        nodes = {role: api.create(case, role, commit) for role,commit in zip(ROLES,(s,j,t))}
        manifest[case] = {'state':s,'journal':j,'ticket':t,'nodes':nodes}
    emit({'scope':'SYNTHETIC_PRE_ADMISSION','manifest':manifest})
    with open(os.environ['GITHUB_OUTPUT'], 'a', encoding='utf-8') as f:
        f.write('manifest='+canonical(manifest).decode('ascii')+'\n')


def initial(api, case, m):
    need(set(m) == {'state','journal','ticket','nodes'} and set(m['nodes']) == set(ROLES), 'invalid preparation manifest')
    for role, expected in [('state', row(case,'state','INITIAL')), ('journal',row(case,'journal','INITIAL')),
                           ('ticket',ticket(case,m['state'],m['journal']))]:
        api.record(pin(m[role]), expected, BASE)
        need(api.head(case,role)[1] == m['nodes'][role], 'ref identity changed')
    need(api.head(case,'ticket')[0] == m['ticket'], 'pre-admission ticket changed')
    return ticket(case,m['state'],m['journal'])


def observed(api, case, m):
    t = initial(api,case,m)
    s,j = (api.head(case,role)[0] for role in ('state','journal'))
    if case == 'claim-unknown':
        need((s,j) == (m['state'],m['journal']), 'unexpected effect in before-dispatch case')
    else:
        claim = pin(api.commit(j)['parents'][0]['sha'])
        api.record(claim,row(case,'journal','CLAIMED',intent_sha256=t['intent_sha256']),m['journal'])
        api.record(s,row(case,'state','PUBLISHED',intent_sha256=t['intent_sha256']),m['state'])
        api.record(j,row(case,'journal','RESOLVED',intent_sha256=t['intent_sha256'],published=s),claim)
    return {'state':s,'journal':j,'ticket':m['ticket'],'intent_sha256':t['intent_sha256']}


def first(api, manifest):
    for case in CASES:
        m=manifest[case]; t=initial(api,case,m)
        need((api.head(case,'state')[0],api.head(case,'journal')[0]) == (m['state'],m['journal']), 'noninitial authority refs')
        admitted(t,t['intent'],os.environ['GITHUB_JOB'])
        if case == 'claim-unknown':
            # Controlled loss before dispatch, NOT evidence of a real network loss.
            emit({'case':case,'injection':'BEFORE_AUTHORITY_CAS_DISPATCH','ticket_active':True})
            continue
        c=api.stage(m['journal'],row(case,'journal','CLAIMED',intent_sha256=t['intent_sha256']))
        api.cas(case,{'journal':(m['journal'],c)})
        need(api.head(case,'journal')[0]==c,'claim not independently visible')
        s=api.stage(m['state'],row(case,'state','PUBLISHED',intent_sha256=t['intent_sha256']))
        j=api.stage(c,row(case,'journal','RESOLVED',intent_sha256=t['intent_sha256'],published=s))
        api.cas(case,{'state':(m['state'],s),'journal':(m['journal'],j)},expect_reject=True)
        need((api.head(case,'state')[0],api.head(case,'journal')[0]) == (m['state'],c), 'partial effect from stale two-ref CAS')
        api.cas(case,{'state':(m['state'],s),'journal':(c,j)})
        need((api.head(case,'state')[0],api.head(case,'journal')[0]) == (s,j), 'atomic publication missing')
        # Controlled expiry AFTER actual publication; never clear ticket here.
        emit({'case':case,'atomic_stale_rejected_no_partial_effect':True,'atomic_publish':True,
              'injection':'GUARD_EXPIRED_AFTER_ACTUAL_PUBLICATION','ticket_active':True,'published':s,'journal':j})


def restart(api,manifest):
    for case in CASES:
        m=manifest[case]; before=observed(api,case,m); t=initial(api,case,m)
        denied=[]
        for proposed in (t['intent'],{**t['intent'],'operation':case+'-B'}):
            try:
                admitted(t,proposed,os.environ['GITHUB_JOB'])
            except RuntimeError as exc:
                need(str(exc)=='durable ticket blocks new/restarted broker','wrong refusal')
                denied.append(proposed['operation'])
            else:
                raise RuntimeError('unexpected restarted admission')
        need(observed(api,case,m)==before,'refs changed across refusal')
        emit({'case':case,'fresh_job_denied':denied,'actual_authority_mutations':0,**before})


def readback(api,manifest):
    for case in CASES:
        m=manifest[case]; v=observed(api,case,m)
        raw=canonical(ticket(case,m['state'],m['journal']))
        status,_=api.request(api.root+'/git/blobs',{'encoding':'base64','content':b64encode(raw).decode('ascii')})
        need(status==403,'independent read-only denial not proved HTTP '+str(status))
        emit({'case':case,'scope':'SYNTHETIC_READBACK','read_only_write_denial_http':status,**v,
              'official_authority':False,'official_run':False,'product_latch_qualified':False})


def main():
    global RUN
    RUN=os.environ['GITHUB_RUN_ID']
    need(re.fullmatch('[0-9]{1,20}',RUN) is not None and os.environ['GITHUB_REPOSITORY']==REPO
         and os.environ['GITHUB_REF']=='refs/heads/'+BRANCH and os.environ['GITHUB_RUN_ATTEMPT']=='1', 'wrong run identity')
    need(len(sys.argv)==2 and sys.argv[1] in ('prepare','broker_first','broker_restart','readback'), 'wrong job mode')
    mode=sys.argv[1]
    need(os.environ['GITHUB_JOB']==mode, 'wrong workflow job')
    api=API()
    if mode=='prepare':
        prepare(api); return
    manifest=json.loads(os.environ['QUAL_MANIFEST'])
    need(set(manifest)==set(CASES),'wrong manifest scope')
    {'broker_first':first,'broker_restart':restart,'readback':readback}[mode](api,manifest)


if __name__=='__main__':
    main()
