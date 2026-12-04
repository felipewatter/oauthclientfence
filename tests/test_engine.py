import copy
import json
from pathlib import Path
import tempfile
import unittest
from dataclasses import replace
from oauthclientfence.engine import audit, compare, uri_parts, RULES
from oauthclientfence.model import parse_inventory, parse_policy, read_json, InputError

ROOT = Path(__file__).resolve().parents[1]
BASE = json.loads((ROOT/'examples/baseline.json').read_text())
POLICY = json.loads((ROOT/'examples/policy.json').read_text())
CLIENT = parse_inventory(BASE)['portal']
P = parse_policy(POLICY)

class EngineTests(unittest.TestCase):
    def test_baseline(self): self.assertEqual(audit(parse_inventory(BASE), P), [])
    def test_candidate(self):
        c = parse_inventory(json.loads((ROOT/'examples/candidate.json').read_text()))
        self.assertEqual({f.rule for f in audit(c,P)}, {'OFC001','OFC002','OFC003','OFC004','OFC005','OFC009','OFC010'})
    def test_every_audit_rule(self):
        cases = {
            'OFC001':dict(grants=('password',)), 'OFC002':dict(pkce='plain'),
            'OFC003':dict(redirect_match='pattern'), 'OFC004':dict(redirects=('https://portal.example.com/*',)),
            'OFC005':dict(redirects=('https://other.example.com/cb',)), 'OFC006':dict(auth_method='client_secret_basic'),
            'OFC007':dict(kind='web'), 'OFC008':dict(grants=('client_credentials',)),
            'OFC009':dict(refresh_protection='none'), 'OFC010':dict(scopes=('admin',)),
            'OFC011':dict(issuers=()), 'OFC012':dict(issuers=('https://identity.example.com/a','https://identity.example.com/b')),
            'OFC013':dict(auth_method='client_secret_post'), 'OFC014':dict(origins=('https://portal.example.com/path',)),
            'OFC015':dict(redirects=()), 'OFC016':dict(kind='service'), 'OFC017':dict(grants=()),
            'OFC018':dict(grants=('device_code',)), 'OFC019':dict(grants=('refresh_token',)), 'OFC020':dict(kind='native'),
        }
        self.assertEqual(set(cases), {x for x in RULES if x.startswith('OFC')})
        for rule, changes in cases.items():
            with self.subTest(rule=rule): self.assertIn(rule, {f.rule for f in audit({'portal':replace(CLIENT,**changes)},P)})
    def test_diff(self):
        a={'portal':CLIENT,'gone':replace(CLIENT,id='gone')}
        b={'portal':replace(CLIENT,pkce='none',scopes=('email',)), 'new':replace(CLIENT,id='new')}
        self.assertEqual({f.rule for f in compare(a,b)}, {x for x in RULES if x.startswith('OFD')})
    def test_diff_noop(self): self.assertEqual(compare({'portal':CLIENT},{'portal':CLIENT}),[])
    def test_diff_all_fields(self):
        for field in ('kind','auth_method','pkce','redirect_match','refresh_protection','mixup_defense'):
            with self.subTest(field=field): self.assertEqual(compare({'portal':CLIENT},{'portal':replace(CLIENT,**{field:'different'})})[0].field,field)
        for field in ('grants','redirects','origins','scopes','issuers'):
            with self.subTest(field=field): self.assertEqual(compare({'portal':CLIENT},{'portal':replace(CLIENT,**{field:()})})[0].rule,'OFD005')
    def test_scope_count_and_fingerprint(self):
        f = audit({'portal':replace(CLIENT,scopes=('a','b'))},P)[0]
        self.assertEqual(f.count,2)
        self.assertEqual(f.as_dict()['fingerprint'], replace(f,count=3).as_dict()['fingerprint'])
    def test_loopback_policy(self):
        native=replace(CLIENT,kind='native',origins=(),redirects=('http://[::1]:1234/cb',))
        self.assertEqual(audit({'portal':native},P),[])
        self.assertIn('OFC004',{f.rule for f in audit({'portal':native},replace(P,allow_native_loopback=False))})
    def test_uri_good(self):
        for u in ('https://portal.example.com/cb','https://portal.example.com:443/cb?x=1','https://xn--bcher-kva.example/cb'):
            with self.subTest(u=u): self.assertIsNotNone(uri_parts(u))
    def test_uri_bad(self):
        for u in ('https://portal.example.com.evil/*','https://portal.example.com@evil.example/cb','https://portal.example.com/#','https://portal.example.com/%2e%2e/cb','https://portal.example.com/%0A','https://portal.example.com/%5c','https://portal.example.com/%252e','https://portal.example.com/%GG','https://portal.example.com:65536/cb','https://portal.example.com:0/cb','https://portal.example.com:/cb','https://portal.example.com/../cb','https://portal.example.com\\evil','http://portal.example.com/cb','https://127.0.0.1/cb','https://[::1]/cb','https://PORTAL.example.com/cb','https://portal.example.com./cb','https://0x7f000001/cb','https://example.123/cb','https://portal.example.com/\tcb','//portal.example.com/cb','com.example.app:/cb','https://portal.example.com/é','https://[broken/cb','https://portal.example.com/%40'):
            with self.subTest(u=u): self.assertIsNone(uri_parts(u))
    def test_native_loopback(self):
        for u in ('http://127.0.0.1:1234/cb','http://[::1]/cb'):
            with self.subTest(u=u): self.assertIsNotNone(uri_parts(u,native_loopback=True)); self.assertIsNone(uri_parts(u))
        for u in ('http://localhost/cb','http://127.1/cb','http://127.0.0.1.evil.example/cb','http://127.0.0.1'):
            with self.subTest(u=u): self.assertIsNone(uri_parts(u,native_loopback=True))
    def test_origin_issuer(self):
        self.assertIsNotNone(uri_parts('https://portal.example.com',origin=True))
        for u in ('https://portal.example.com/','https://portal.example.com?','https://portal.example.com?x=1'):
            with self.subTest(u=u): self.assertIsNone(uri_parts(u,origin=True))
        self.assertIsNone(uri_parts('https://portal.example.com?',issuer=True))
        self.assertIsNotNone(uri_parts('https://portal.example.com/realm',issuer=True))

class ModelTests(unittest.TestCase):
    def test_schema_rejections(self):
        for mutate in (lambda d:d.update(schema_version=True),lambda d:d.update(schema_version=2),lambda d:d.update(extra='secret'),lambda d:d.update(clients={}),lambda d:d.update(clients=[]),lambda d:d.update(clients=[d['clients'][0]]*501),lambda d:d['clients'].append(d['clients'][0]),lambda d:d['clients'][0].update(id='bad\n'),lambda d:d['clients'][0].update(id=[]),lambda d:d['clients'][0].update(client_secret='secret'),lambda d:d['clients'][0].pop('pkce'),lambda d:d['clients'][0].update(kind=[]),lambda d:d['clients'][0].update(grants=['unknown']),lambda d:d['clients'][0].update(scopes=['a','a']),lambda d:d['clients'][0].update(scopes=[{}]),lambda d:d['clients'][0].update(scopes=['a b']),lambda d:d['clients'][0].update(scopes=['x']*101),lambda d:d['clients'][0].update(scopes=['x'*2049]),lambda d:d['clients'][0].update(scopes='x')):
            with self.subTest(mutate=mutate):
                d=copy.deepcopy(BASE); mutate(d)
                with self.assertRaises(InputError): parse_inventory(d)
    def test_policy_rejections(self):
        for key,value in [('redirect_hosts',['*.example.com']),('issuer_hosts',['UPPER.example.com']),('allow_native_loopback',1),('allowed_scopes',['a','a'])]:
            with self.subTest(key=key):
                d=copy.deepcopy(POLICY); d[key]=value
                with self.assertRaises(InputError): parse_policy(d)
    def test_read_rejections(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'data'
            for data in (b'{"a":1,"a":2}', b'{"a":NaN}', b'\xff',b'{',b'['*3000,b' '* (2*1024*1024+1)):
                with self.subTest(length=len(data)):
                    p.write_bytes(data)
                    with self.assertRaises(InputError): read_json(p)
            with self.assertRaises(InputError): read_json(p.with_name('missing'))
    def test_read_digest(self):
        d,digest=read_json(ROOT/'examples/baseline.json');self.assertEqual(d,BASE);self.assertEqual(len(digest),64)
    def test_order_independent(self):
        d=copy.deepcopy(BASE);d['clients'].reverse();d['clients'][2]['scopes'].reverse()
        self.assertEqual(parse_inventory(d),parse_inventory(BASE))
