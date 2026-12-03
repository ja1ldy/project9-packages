# Project9 contributions are under ISC. See LICENSE for scope and upstream terms.
import hashlib
from html.parser import HTMLParser
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from urllib.parse import unquote, urlsplit

verifier = Path(sys.argv[1]).resolve(strict=True)
builder = Path(__file__).with_name('build-site.py').resolve()


class Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []

    def handle_starttag(self, tag, attrs):
        assert tag not in ('script', 'iframe', 'img', 'object')
        for name, value in attrs:
            if name == 'href':
                self.links.append(value)


with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    repo = root / 'repo'
    base = repo / 'current/i386'
    archives = base / 'packages'
    archives.mkdir(parents=True)
    key = root / 'private.pem'
    trusted = root / 'trusted.pub'

    def openssl(*args):
        return subprocess.check_output(['openssl', *map(str, args)], stderr=subprocess.DEVNULL)

    openssl('genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:3072', '-out', key)
    modulus = openssl('rsa', '-in', key, '-modulus', '-noout')
    trusted.write_bytes(bytes.fromhex(modulus.decode().strip().split('=')[1]))
    (base / 'current.pub').write_bytes(trusted.read_bytes())
    payload = b'catalog fixture only'

    def publish(names):
        rows = ['P9PKG1', f'repo\tcurrent\ti386\tp9-i386-1\t1\t{int(time.time())+86400}']
        for name in names:
            path = archives / (name + '-1.0-i386.tar.gz')
            path.write_bytes(payload)
            rows.append(f'pkg\t{name}\t1.0\t{len(payload)}\t{hashlib.sha256(payload).hexdigest()}\t-')
        (base / 'PACKAGES').write_text('\n'.join(rows) + '\n')
        openssl('dgst', '-sha256', '-sign', key, '-out', base / 'PACKAGES.sig', base / 'PACKAGES')

    def run(success=True):
        result = subprocess.run([sys.executable, str(builder), '--repo', str(repo), '--verifier', str(verifier),
                                 '--current-key', str(trusted)], capture_output=True, timeout=20)
        assert (result.returncode == 0) == success, (result.stdout, result.stderr)

    def check_links():
        for path in repo.rglob('*.html'):
            parser = Links()
            parser.feed(path.read_text())
            assert path.stat().st_size < 24576
            for link in parser.links:
                if not urlsplit(link).scheme:
                    assert (path.parent / unquote(link)).is_file(), (path, link)

    publish(['hello'])
    (repo / 'catalog.tsv').write_text('hello\t1.0\tfixture <description>\thttps://example.org/source\n')
    run()
    check_links()
    detail = base / 'info/hello.html'
    assert 'pkg_add hello' in detail.read_text()
    assert 'fixture &lt;description&gt;' in detail.read_text()
    assert 'not signed package metadata' in detail.read_text()
    assert 'not been published' in (repo / 'stable/i386/index.html').read_text()
    original = (repo / 'index.html').read_bytes()
    signature = (base / 'PACKAGES.sig').read_bytes()
    (base / 'PACKAGES.sig').write_bytes(b'\0' * 384)
    run(False)
    assert (repo / 'index.html').read_bytes() == original
    (base / 'PACKAGES.sig').write_bytes(signature)
    archive = archives / 'hello-1.0-i386.tar.gz'
    archive.write_bytes(b'changed')
    run(False)
    assert detail.is_file()
    archive.write_bytes(payload)
    public = base / 'current.pub'
    public.write_bytes(b'\0' * 384)
    run(False)
    public.write_bytes(trusted.read_bytes())
    publish([f'pkg-{i:03d}' for i in range(51)])
    run()
    check_links()
    assert (base / 'page-2.html').is_file()
    assert (archives / 'page-2.html').is_file()
    assert not detail.exists()
    publish(['hello'])
    run()
    check_links()
    assert not (base / 'page-2.html').exists()
    assert not (archives / 'page-2.html').exists()
    assert (archives / 'pkg-000-1.0-i386.tar.gz').read_bytes() == payload
    print('static catalog signature, key, archive, links, pagination and cleanup tests passed')
