#!/usr/bin/env python3
# Project9 contributions are under ISC. See LICENSE for scope and upstream terms.
import argparse
import hashlib
import html
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
from urllib.parse import quote, urlsplit

CHANNELS = ('current', 'stable')
ARCH = 'i386'
ABI = 'p9-i386-1'
PAGE_SIZE = 50
NAME = re.compile(r'[a-z0-9][a-z0-9-]{0,63}\Z')
VERSION = re.compile(r'[0-9][a-zA-Z0-9._+-]{0,63}\Z')
DIGEST = re.compile(r'[0-9a-f]{64}\Z')
CSS = '''html { background: #fafafa; color: #202020; }
body { font: 100% sans-serif; line-height: 1.5; margin: 0 auto; padding: 0.7em 1em; max-width: 52em; word-wrap: break-word; }
a { color: #174c82; }
a:visited { color: #624b75; }
header, footer, nav { display: block; margin: 0.8em 0; }
header, footer { border-bottom: 1px solid #ccc; padding: 0.4em 0; }
footer { border-bottom: 0; border-top: 1px solid #ccc; }
h1 { font-size: 1.6em; margin: 0.6em 0; }
h2 { font-size: 1.2em; margin-top: 1.3em; }
li { margin: 0.45em 0; }
dt { font-weight: bold; margin-top: 0.6em; }
dd { margin-left: 1em; }
code { font-family: monospace; word-wrap: break-word; }
.notice { border-left: 3px solid #777; padding-left: 0.7em; }
.small { font-size: 0.9em; color: #444; }
'''


def integer(text, maximum):
    if not re.fullmatch(r'[1-9][0-9]{0,9}', text) or int(text) > maximum:
        raise ValueError('invalid numeric field: ' + text)
    return int(text)


def regular(path, maximum):
    if path.is_symlink() or not path.is_file() or path.stat().st_size > maximum:
        raise ValueError('missing, unsafe or oversized file: ' + str(path))
    return path


def sha256(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for data in iter(lambda: f.read(65536), b''):
            h.update(data)
    return h.hexdigest()


def require_dir(path):
    if path.is_symlink() or (path.exists() and not path.is_dir()):
        raise ValueError('unsafe directory: ' + str(path))


def parse(root, channel, key, verifier):
    base = root / channel / ARCH
    for directory in (root / channel, base, base / 'packages'):
        require_dir(directory)
    index, sig, public = (base / n for n in ('PACKAGES', 'PACKAGES.sig', channel + '.pub'))
    if not any(p.exists() or p.is_symlink() for p in (index, sig, public)):
        if (base / 'packages').exists() and any((base / 'packages').glob('*.tar.gz')):
            raise ValueError('archives without an index: ' + str(base))
        return None
    if key is None:
        raise ValueError('provide an independently trusted ' + channel + ' key')
    regular(index, 1024 * 1024)
    for path in (sig, public, key):
        if regular(path, 384).stat().st_size != 384:
            raise ValueError('invalid key or signature length: ' + str(path))
    if public.read_bytes() != key.read_bytes():
        raise ValueError('published public key does not match trusted key: ' + channel)
    subprocess.run([str(verifier), str(key), str(sig), str(index)], check=True,
                   stdout=subprocess.DEVNULL, timeout=15)
    raw = index.read_bytes()
    if not raw.endswith(b'\n') or any(b not in (9, 10) and not 32 <= b <= 126 for b in raw):
        raise ValueError('invalid index encoding: ' + channel)
    lines = raw[:-1].decode('ascii').split('\n')
    if len(lines) < 2 or len(lines) > 4098 or lines[0] != 'P9PKG1' or any(len(x) > 4095 for x in lines):
        raise ValueError('invalid index header or bounds: ' + channel)
    header = lines[1].split('\t')
    if len(header) != 6 or header[:4] != ['repo', channel, ARCH, ABI]:
        raise ValueError('invalid repository header: ' + channel)
    generation, expires = [integer(n, 2147483647) for n in header[4:]]
    packages = {}
    previous = ''
    for line in lines[2:]:
        v = line.split('\t')
        if len(v) != 6 or v[0] != 'pkg':
            raise ValueError('invalid package record: ' + channel)
        _, name, version, count, digest, deps = v
        if not NAME.fullmatch(name) or not VERSION.fullmatch(version) or name <= previous or not DIGEST.fullmatch(digest):
            raise ValueError('invalid or unordered package record: ' + name)
        previous = name
        count = integer(count, 64 * 1024 * 1024)
        dependencies = {}
        if deps != '-':
            for dep in deps.split(','):
                fields = dep.split('=')
                if len(fields) != 2 or not NAME.fullmatch(fields[0]) or not VERSION.fullmatch(fields[1]):
                    raise ValueError('invalid dependency: ' + name)
                dn, dv = fields
                if dn == name or dn in dependencies or (dependencies and dn <= next(reversed(dependencies))):
                    raise ValueError('unordered or repeated dependency: ' + name)
                dependencies[dn] = dv
            if len(dependencies) > 32:
                raise ValueError('too many dependencies: ' + name)
        filename = f'{name}-{version}-{ARCH}.tar.gz'
        archive = regular(base / 'packages' / filename, 64 * 1024 * 1024)
        if archive.stat().st_size != count or sha256(archive) != digest:
            raise ValueError('archive does not match index: ' + filename)
        packages[name] = dict(name=name, version=version, size=count, digest=digest,
                              dependencies=dependencies, filename=filename)
    # validate the complete graph without recursion
    incoming = {name: len(p['dependencies']) for name, p in packages.items()}
    dependents = {name: [] for name in packages}
    for name, p in packages.items():
        for dn, dv in p['dependencies'].items():
            if dn not in packages or packages[dn]['version'] != dv:
                raise ValueError('missing exact dependency: ' + name)
            dependents[dn].append(name)
    ready = [n for n, count in incoming.items() if count == 0]
    visited = 0
    while ready:
        n = ready.pop()
        visited += 1
        for dep in dependents[n]:
            incoming[dep] -= 1
            if incoming[dep] == 0:
                ready.append(dep)
    if visited != len(packages):
        raise ValueError('dependency cycle: ' + channel)
    return dict(generation=generation, expires=expires, packages=packages, fingerprint=sha256(key))


def e(value):
    return html.escape(str(value), quote=True)


def link(path, label):
    return '<a href="' + e(path) + '">' + e(label) + '</a>'


def href(path):
    return quote(path, safe='/.-_')


def listing(items):
    return '<ul>\n' + ''.join('<li>' + x + '</li>\n' for x in items) + '</ul>\n'


def page(title, body, depth):
    top = '../' * depth
    return ('<!doctype html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
            '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
            '<title>' + e(title) + ' | project9 packages</title>\n'
            '<link rel="stylesheet" href="' + top + 'site.css">\n</head>\n<body>\n'
            '<header><strong>project9 packages</strong></header>\n<nav>' +
            ' | '.join(link(top + p, label) for p, label in (
                ('index.html', 'home'), ('current/index.html', 'current'), ('stable/index.html', 'stable'))) +
            ' | ' + link('https://github.com/ja1ldy/project9', 'source') + '</nav>\n'
            '<h1>' + e(title) + '</h1>\n' + body +
            '<footer class="small">static package catalog &middot; use pkg_add to authenticate packages</footer>\n'
            '</body>\n</html>\n')


def expiry(timestamp):
    return time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime(timestamp))


def size(n):
    if n < 1024:
        return f'{n} bytes'
    if n < 1024 * 1024:
        return f'{n / 1024:.1f} KiB ({n} bytes)'
    return f'{n / (1024 * 1024):.1f} MiB ({n} bytes)'


def digest_html(digest):
    return '<code>' + digest[:32] + '<br>' + digest[32:] + '</code>'


def paginate(items, render, title, prefix, intro, depth, pages):
    count = max(1, (len(items) + PAGE_SIZE - 1) // PAGE_SIZE)
    for i in range(count):
        filename = 'index.html' if i == 0 else f'page-{i+1}.html'
        controls = []
        if i:
            controls.append(link('index.html' if i == 1 else f'page-{i}.html', 'previous'))
        if i + 1 < count:
            controls.append(link(f'page-{i+2}.html', 'next'))
        navigation = '<p class="small">page ' + str(i+1) + ' of ' + str(count)
        if controls:
            navigation += ' | ' + ' | '.join(controls)
        navigation += '</p>\n'
        chunk = items[i*PAGE_SIZE:(i+1)*PAGE_SIZE]
        body = intro + navigation + (listing([render(item) for item in chunk]) if chunk else '<p>no published packages</p>\n') + navigation
        pages[prefix / filename] = page(title, body, depth)


def notes(root):
    path = root / 'catalog.tsv'
    if not path.exists() and not path.is_symlink():
        return {}
    regular(path, 256 * 1024)
    result = {}
    for line in path.read_text(encoding='utf-8').splitlines():
        fields = line.split('\t')
        if len(fields) != 4:
            raise ValueError('invalid catalog notes row')
        name, version, description, source = fields
        if (not NAME.fullmatch(name) or not VERSION.fullmatch(version) or not description or len(description) > 512
                or any(ord(c) < 32 or ord(c) == 127 for c in description) or (name, version) in result):
            raise ValueError('invalid catalog notes: ' + name)
        if source != '-':
            url = urlsplit(source)
            if url.scheme != 'https' or not url.hostname or url.username or url.password or len(source) > 512 or any(ord(c) <= 32 for c in source):
                raise ValueError('invalid catalog source link: ' + name)
        result[name, version] = (description, source)
    return result


def build(root, repos):
    metadata = notes(root)
    pages = {Path('site.css'): CSS}
    home = ('<p>official binary package repository for the project9 operating system.</p>\n'
            '<p>packages use the i386 architecture and signed repository indexes. '
            'the website is a catalog, not a source of signing trust.</p>\n<h2>browse repositories</h2>\n')
    home += listing([link(c + '/index.html', c + '/') + (' &mdash; ' + str(len(r['packages'])) + ' packages, generation ' + str(r['generation']) if r else ' &mdash; not published')
                     for c, r in repos.items()])
    home += ('<h2>using packages</h2>\n<p>on project9, install a package by name with '
             '<code>pkg_add name</code>. use <code>pkg_info</code> to list installed packages. '
             'the current channel is used by the current client.</p>\n'
             '<p class="notice">always verify repository signatures and package hashes through project9. '
             'the catalog records the signed index expiry; an old page does not extend its validity.</p>\n'
             '<p>' + link('https://github.com/ja1ldy/project9-packages', 'repository on github') + '</p>\n')
    pages[Path('index.html')] = page('package repository', home, 0)
    for channel, repo in repos.items():
        ch = Path(channel)
        base = ch / ARCH
        pages[ch / 'index.html'] = page(channel + '/', '<p>' + link('../index.html', '../') + '</p>\n' + listing([link('i386/index.html', 'i386/')]), 1)
        intro = '<p>' + link('../index.html', '../') + ' | ' + link('packages/index.html', 'browse archives') + '</p>\n'
        if repo:
            intro += ('<p>architecture: i386 &middot; abi: p9-i386-1 &middot; generation: ' + str(repo['generation']) +
                      ' &middot; ' + str(len(repo['packages'])) + ' packages</p>\n'
                      '<p>signed index expiry: ' + expiry(repo['expires']) + '</p>\n<h2>repository files</h2>\n' +
                      listing([link(n, n) for n in ('PACKAGES', 'PACKAGES.sig', channel + '.pub')]) +
                      '<p class="small">public key sha256 (compare against an independently trusted key):<br>' + digest_html(repo['fingerprint']) + '</p>\n<h2>packages</h2>\n')
        else:
            intro += '<p>this channel has not been published. no signing key or index is advertised.</p>\n'
        items = list(repo['packages'].values()) if repo else []
        paginate(items, lambda p: link('info/' + href(p['name']) + '.html', p['name'] + '-' + p['version']) + ' &mdash; ' + e(size(p['size'])),
                 channel + '/i386/', base, intro, 2, pages)
        paginate(items, lambda p: link(href(p['filename']), p['filename']) + ' &mdash; ' + e(size(p['size'])) + ' (' + link('../info/' + href(p['name']) + '.html', 'info') + ')',
                 channel + '/i386/packages/', base / 'packages', '<p>' + link('../index.html', '../') + '</p>\n', 3, pages)
        for p in items:
            name = p['name']
            deps = p['dependencies']
            fields = [('version', e(p['version'])), ('channel', e(channel)), ('architecture', ARCH), ('abi', ABI),
                      ('compressed size', e(size(p['size']))), ('sha256', digest_html(p['digest'])),
                      ('dependencies', ', '.join(link(href(dn) + '.html', dn + '=' + dv) for dn, dv in deps.items()) if deps else 'none')]
            body = '<p>' + link('../index.html', '../') + ' | ' + link('../packages/index.html', 'browse archives') + '</p>\n<dl>\n'
            body += ''.join('<dt>' + e(k) + '</dt><dd>' + v + '</dd>\n' for k, v in fields) + '</dl>\n'
            note = metadata.get((name, p['version']))
            if note:
                description, source = note
                body += '<h2>maintainer notes</h2><p>' + e(description) + '</p>\n'
                if source != '-':
                    body += '<p>' + link(source, 'source code') + '</p>\n'
                body += '<p class="small">these descriptive notes are not signed package metadata.</p>\n'
            if channel == 'current' and not deps:
                body += '<h2>install on project9</h2><p><code>pkg_add ' + e(name) + '</code></p>\n'
            else:
                body += '<p class="notice">the current client does not install from this channel or resolve dependencies automatically.</p>\n'
            body += '<p>' + link('../packages/' + href(p['filename']), 'download archive') + '</p>\n'
            body += '<p class="small">source: signed generation ' + str(repo['generation']) + ', expires ' + expiry(repo['expires']) + '. ' + link('../PACKAGES', 'view index') + '</p>\n'
            pages[base / 'info' / (name + '.html')] = page(name + '-' + p['version'], body, 3)
    # publish only generated files after all signed inputs have been checked
    for channel in CHANNELS:
        require_dir(root / channel / ARCH / 'info')
    for path in pages:
        for parent in path.parents:
            require_dir(root / parent)
        target = root / path
        if target.is_symlink() or (target.exists() and not target.is_file()):
            raise ValueError('unsafe output: ' + str(target))
    for path, content in pages.items():
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix='.site-', dir=target.parent)
        try:
            with os.fdopen(fd, 'w', encoding='utf-8', newline='\n') as f:
                f.write(content)
            os.chmod(tmp, 0o644)
            os.replace(tmp, target)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
    for channel in CHANNELS:
        base = root / channel / ARCH
        for directory, pattern in ((base, 'page-*.html'), (base / 'packages', 'page-*.html'), (base / 'info', '*.html')):
            require_dir(directory)
            for path in directory.glob(pattern):
                if path.relative_to(root) not in pages and path.is_file() and not path.is_symlink():
                    path.unlink()
    print(f'generated {len(pages)} static files')


def main():
    parser = argparse.ArgumentParser(description='generate the static project9 package catalog')
    parser.add_argument('--repo', type=Path, default=Path('.'))
    parser.add_argument('--verifier', type=Path, required=True)
    parser.add_argument('--current-key', type=Path)
    parser.add_argument('--stable-key', type=Path)
    args = parser.parse_args()
    try:
        root = args.repo.resolve(strict=True)
        repos = {c: parse(root, c, getattr(args, c + '_key'), args.verifier.resolve(strict=True)) for c in CHANNELS}
        build(root, repos)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, 'build-site: ' + str(error) + '\n')


if __name__ == '__main__':
    main()
