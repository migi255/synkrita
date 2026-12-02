"""Bounded discovery through the existing hosted publication/approval boundary."""
import asyncio
from contextlib import closing
import json
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import httpx
import pytest

from synkrita import pilot_storage
from synkrita.models import canonical, digest
from synkrita.pilot_auth import OAuthConfig, Principal
from synkrita.pilot_storage import HostedStore
from synkrita.pilot_usage import UsageLedger
from synkrita.remote_server import ACCESS, create_remote_app


CONFIG = OAuthConfig('https://issuer.example.test/', 'https://pilot.example.test/mcp',
                     'https://issuer.example.test/jwks', ('fixture',))
SECRET = 'UNPUBLISHED_TITLE_MARKER'


class Verifier:
    config = CONFIG

    async def verify(self, token):
        if token not in ('alice', 'bob', 'no-scope'):
            return None
        return Principal(CONFIG.issuer, 'bob' if token=='no-scope' else token, 'fixture', 'synthetic',
                         int(time.time())+300, frozenset() if token=='no-scope' else frozenset({ACCESS}))


def publish_fixture(store, label='FIXTURE_PROTEIN_001'):
    """Existing public projection + signed scoped activation, synthetic data only."""
    source = 'https://synthetic.example.test/mcp'
    now = time.time()
    cap = {'name': 'lookup', 'input_schema': {'type': 'object'},
           'output_schema': {'type': 'object', 'required': ['record']}}
    store.authorize_source('fixture', source)
    policy = store.add_source_policy(identity=source, operation='lookup', contract_sha=digest(cap),
        license='Synthetic fixture; redistribution permitted', retain_until=int(now)+3600,
        projection={'id': {'path': '/output/record/id', 'type': 'identifier'},
                    'value': {'path': '/output/record/value', 'type': 'number'}})
    body = {'identity': source, 'view': 'public', 'capability': cap, 'arguments': {},
            'observed_at': now, 'output': {'record': {'id': label, 'value': 21}, 'private_title': SECRET}}
    receipt = store.retain_public(body, policy)
    refs = {'source': store.public(receipt)['evidence']['reference']}
    scope = {'species': 'synthetic', 'release': 'v1'}
    candidate, sha = store.propose(statement='Synthetic marker linkage '+label, scope=scope,
        allowed_uses=['fixture_lookup'], semantics={'source': 'fixture-only-v1'}, references=refs,
        expires_at=now+600, max_evidence_age=60)
    key = Ed25519PrivateKey.generate()
    reviewer = store.add_reviewer(key.public_key().public_bytes_raw().hex(), scope, ['fixture_lookup'])
    attestation = {'purpose': 'synkrita-hosted-approval-v1', 'reviewer': reviewer,
        'candidate': candidate, 'candidate_sha256': sha, 'verdict': 'approve',
        'basis': 'Synthetic technical test, not independent biological review',
        'reviewed_at': time.time(), 'use': 'fixture_lookup'}
    decision = store.activate(attestation, key.sign(canonical(attestation).encode()).hex(), refs)
    return {'policy': policy, 'receipt': receipt, 'decision': decision, 'reviewer': reviewer,
            'candidate': candidate, 'now': now}


async def call(client, name='discover_qualified_decisions', args=None, actor='alice'):
    return await client.post('/mcp', headers={'Authorization': 'Bearer '+actor,
        'Accept': 'application/json, text/event-stream'}, json={'jsonrpc': '2.0', 'id': 1,
        'method': 'tools/call', 'params': {'name': name, 'arguments': {} if args is None else args}})


def test_discovery_is_authorized_projection_only_and_retrievable(tmp_path):
    path = tmp_path/'hosted.sqlite'
    with closing(HostedStore(path)) as store:
        alice = store.enroll(CONFIG.issuer, 'alice')
        store.enroll(CONFIG.issuer, 'bob')
        fixture = publish_fixture(store)
        private = store.create_private(alice, 'PRIVATE_QUESTION_MARKER', 'PRIVATE_NOTES_MARKER')
        # An unactivated candidate and an unpublished response are never searchable.
        store.put('receipt', {'output': {'title': 'UNPUBLISHED_RECORD_MARKER'}})
        with UsageLedger(path) as ledger:
            app = create_remote_app(store, CONFIG, Verifier(), usage=ledger)
            async def exercise():
                async with app.mcp.router.lifespan_context(app.mcp), httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=app), base_url='https://pilot.example.test') as client:
                    assert (await call(client, actor='unknown')).status_code==401
                    assert (await call(client, actor='no-scope')).status_code==403
                    found = (await call(client, args={'query': 'fixture_protein_001', 'limit': 1})).json()['result']['structuredContent']
                    item = found['items'][0]
                    assert item['decision_id']==fixture['decision'] and len(found['items'])==1
                    assert 'total' not in found and 'next_cursor' not in found
                    assert item['sources'][0]['selected']=={'id':'FIXTURE_PROTEIN_001','value':21}
                    assert item['sources'][0]['qualification']=='published_source_report'
                    for query in (SECRET,'PRIVATE_QUESTION_MARKER','UNPUBLISHED_RECORD_MARKER','definitely_absent'):
                        empty=(await call(client,args={'query':query})).json()['result']['structuredContent']
                        assert empty=={**found,'items':[]}
                    assert SECRET not in json.dumps(found) and private not in json.dumps(found)
                    again=(await call(client,actor='bob')).json()['result']['structuredContent']
                    assert again==found
                    decision=(await call(client,'read_qualified_decision',{'decision_id':item['decision_id']},'bob')).json()['result']['structuredContent']
                    assert decision['status']=='available' and decision['scientific_truth_established'] is False
                    receipt=(await call(client,'read_public_observation',{'receipt':item['sources'][0]['receipt']},'bob')).json()['result']['structuredContent']
                    assert receipt['evidence']['id']==item['sources'][0]['citation_id']
                    assert 'receipt_sha256' in receipt['evidence']
                    assert (await call(client,'read_investigation',{'investigation_id':private},'bob')).json()['result']['structuredContent']['status']=='unavailable'
                    store.disable_account(alice)
                    assert (await call(client)).status_code==401
            asyncio.run(exercise())
        # New discovery uses the existing tools/call ledger category: no DB migration.
        assert store.db.execute("SELECT count(*) FROM hosted_usage WHERE operation='tools/call' AND tool_executed=1").fetchone()[0]>=6
        audit=store.db.execute("SELECT target FROM hosted_audit WHERE action='decision_discovery'").fetchall()
        assert audit and all(target is None for (target,) in audit)


@pytest.mark.parametrize('change', ['withdraw','revoke','reviewer','expiry','stale','policy_expiry','corrupt'])
def test_ineligible_knowledge_contributes_no_metadata(tmp_path, monkeypatch, change):
    with closing(HostedStore(tmp_path/'hosted.sqlite')) as store:
        fixture=publish_fixture(store)
        if change=='withdraw':store.withdraw_source_policy(fixture['policy'])
        elif change=='revoke':store.revoke_decision(fixture['decision'])
        elif change=='reviewer':store.disable_reviewer(fixture['reviewer'])
        elif change=='expiry':monkeypatch.setattr(pilot_storage.time,'time',lambda:fixture['now']+601)
        elif change=='stale':monkeypatch.setattr(pilot_storage.time,'time',lambda:fixture['now']+61)
        elif change=='policy_expiry':
            with store.db:store.db.execute('UPDATE hosted_source_policies SET retain_until=0')
        else:
            with store.db:store.db.execute('UPDATE records SET body=? WHERE id=?',('{}',fixture['receipt']))
        with store.transaction():
            assert store.discover_qualified()['items']==[]
            assert store.discover_qualified('FIXTURE_PROTEIN_001')['items']==[]


def test_candidate_result_and_byte_budgets(tmp_path, monkeypatch):
    with closing(HostedStore(tmp_path/'hosted.sqlite')) as store:
        for index in range(3):publish_fixture(store, 'FIXTURE_'+str(index))
        monkeypatch.setattr(pilot_storage,'DISCOVERY_CANDIDATES',2)
        original=store.qualified
        calls=[]
        def checked(identifier):
            calls.append(identifier)
            return original(identifier)
        monkeypatch.setattr(store,'qualified',checked)
        with store.transaction():
            result=store.discover_qualified(limit=10)
        assert len(calls)==len(result['items'])==2
        calls.clear()
        with store.transaction():assert len(store.discover_qualified(limit=1)['items'])==1
        assert len(calls)==1
        monkeypatch.setattr(pilot_storage,'DISCOVERY_BYTES',300)
        with store.transaction():small=store.discover_qualified()
        assert small['items']==[] and len(canonical(small).encode())<=300


def test_invalid_arguments_rejected_before_storage(tmp_path, monkeypatch):
    with closing(HostedStore(tmp_path/'hosted.sqlite')) as store:
        store.enroll(CONFIG.issuer,'alice')
        def forbidden(*args):raise AssertionError('Invalid query reached storage')
        monkeypatch.setattr(store,'discover_qualified',forbidden)
        app=create_remote_app(store,CONFIG,Verifier())
        async def exercise():
            async with app.mcp.router.lifespan_context(app.mcp),httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),base_url='https://pilot.example.test') as client:
                for args in ({'limit':0},{'limit':11},{'limit':True},{'limit':'1'},
                             {'query':'x'*129},{'query':'\u03b1'*80},{'query':'bad\nquery'},{'owner':'alice'}):
                    assert (await call(client,args=args)).status_code==400
        asyncio.run(exercise())
