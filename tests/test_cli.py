import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
ROOT=Path(__file__).resolve().parents[1]

def invoke(command='audit', inventory='baseline.json', *args):
    return subprocess.run([sys.executable,'-m','oauthclientfence',command,'--inventory',str(ROOT/'examples'/inventory),'--policy',str(ROOT/'examples/policy.json'),*args],cwd=ROOT,capture_output=True,text=True)

class CliTests(unittest.TestCase):
    def test_pass(self): self.assertEqual(invoke().returncode,0)
    def test_block(self):
        r=invoke('audit','candidate.json');self.assertEqual(r.returncode,1);self.assertIn('BLOCK',r.stdout)
    def test_json(self):
        r=invoke('audit','candidate.json','--format','json');rep=json.loads(r.stdout)
        self.assertEqual(r.returncode,1);self.assertFalse(rep['passed']);self.assertEqual(len(rep['findings']),7);self.assertNotIn('unapproved.example.net',r.stdout)
    def test_sarif(self):
        r=invoke('audit','candidate.json','--format','sarif');rep=json.loads(r.stdout)
        self.assertEqual(rep['version'],'2.1.0');self.assertEqual(len(rep['runs'][0]['results']),7);self.assertEqual(r.returncode,1)
    def test_diff(self):
        r=invoke('diff','candidate.json','--baseline',str(ROOT/'examples/baseline.json'),'--format','json');self.assertEqual(r.returncode,1);self.assertTrue(any(f['rule'].startswith('OFD') for f in json.loads(r.stdout)['findings']))
    def test_missing_input(self):
        r=invoke('audit','missing.json');self.assertEqual(r.returncode,2);self.assertEqual(r.stdout,'');self.assertIn('Input rejected',r.stderr)
    def test_no_secret_in_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'file.json';p.write_text('{"schema_version":1,"clients":[],"secret":"never-print-this"}')
            r=invoke('audit',str(p));self.assertEqual(r.returncode,2);self.assertNotIn('never-print-this',r.stderr)
    def test_deterministic(self):
        self.assertEqual(invoke('audit','candidate.json','--format','json').stdout,invoke('audit','candidate.json','--format','json').stdout)
    def test_threshold(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'file.json';d=json.loads((ROOT/'examples/baseline.json').read_text());d['clients'][1]['auth_method']='client_secret_basic';p.write_text(json.dumps(d))
            self.assertEqual(invoke('audit',str(p)).returncode,0);self.assertEqual(invoke('audit',str(p),'--fail-on','medium').returncode,1)
    def test_version(self):
        r=subprocess.run([sys.executable,'-m','oauthclientfence','--version'],cwd=ROOT,capture_output=True,text=True);self.assertEqual(r.stdout.strip(),'1.0.0')
