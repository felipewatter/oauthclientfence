"""Execute packaged CLI against both fixtures and verify checksums."""
from hashlib import sha256
from pathlib import Path
import subprocess
import sys
ROOT=Path(__file__).resolve().parents[1]
DIST=ROOT/'dist'
entries=(DIST/'SHA256SUMS.txt').read_text().splitlines()
for line in entries:
    digest, name=line.split('  ',1)
    if sha256((DIST/name).read_bytes()).hexdigest()!=digest: raise SystemExit('checksum mismatch')
app=next(DIST.glob('*.pyz'))
for fixture,code in [('baseline.json',0),('candidate.json',1),('missing.json',2)]:
    r=subprocess.run([sys.executable,str(app),'audit','--inventory',str(ROOT/'examples'/fixture),'--policy',str(ROOT/'examples/policy.json'),'--format','json'],cwd=DIST,capture_output=True,text=True)
    if r.returncode!=code: raise SystemExit(f'unexpected smoke exit {r.returncode}, expected {code}')
print('3 packaged CLI cases and SHA-256 checks passed')
