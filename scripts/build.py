"""Build deterministic, uncompressed portable Python zipapp and source archive."""
from hashlib import sha256
from pathlib import Path
import sys
from zipfile import ZIP_STORED, ZipFile, ZipInfo
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from oauthclientfence import __version__


def put(z, name, data):
    i = ZipInfo(name, date_time=(1980,1,1,0,0,0))
    i.create_system = 3
    i.external_attr = 0o100644 << 16
    i.compress_type = ZIP_STORED
    z.writestr(i, data)


def main():
    out = ROOT/'dist'
    out.mkdir(exist_ok=True)
    app = out/f'oauthclientfence-{__version__}.pyz'
    source = out/f'oauthclientfence-{__version__}-source.zip'
    with ZipFile(app, 'w') as z:
        put(z, '__main__.py', b'from oauthclientfence.cli import main\nraise SystemExit(main())\n')
        for p in sorted((ROOT/'oauthclientfence').glob('*.py')):
            put(z, p.relative_to(ROOT).as_posix(), p.read_bytes())
    with ZipFile(source,'w') as z:
        roots = ['README.md', 'README.en.md', 'LICENSE', 'SECURITY.md', 'CONTRIBUTING.md',
                 'CHANGELOG.md', 'RELEASE_NOTES.md', '.gitignore']
        patterns = ['oauthclientfence/*.py', 'tests/*.py', 'scripts/*.py', 'examples/*.json',
                    'docs/*.md', 'docs/assets/*.dot', 'docs/assets/*.svg',
                    '.github/*.yml', '.github/*.md', '.github/workflows/*.yml', '.github/ISSUE_TEMPLATE/*.yml']
        files = {ROOT/name for name in roots}
        for pattern in patterns: files.update(ROOT.glob(pattern))
        for p in sorted(files):
            if not p.is_file() or p.is_symlink() or not p.resolve().is_relative_to(ROOT):
                raise ValueError('unexpected source entry')
            put(z, f'oauthclientfence-{__version__}/{p.relative_to(ROOT).as_posix()}', p.read_bytes())
    (out/'SHA256SUMS.txt').write_bytes(''.join(f'{sha256(p.read_bytes()).hexdigest()}  {p.name}\n' for p in (app,source)).encode())
    print(f'Built {app.name} and {source.name}')

if __name__ == '__main__': main()
