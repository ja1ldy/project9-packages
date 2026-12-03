# package repository website

The static website is generated from the actual signed repository indexes and
archive files. It has no JavaScript, external fonts, images, external CSS,
frameworks, server-side code or client-side package fetching. Each listing is
paginated at 50 entries. The same small CSS file is used by every page.

## generate

On the development host, from the Project9 source tree, run `make check-pkg`
to build the host verifier and run the crypto regressions. Then switch to the
package repository and run:

```sh
python3 tools/build-site.py --repo . \
    --verifier ../project9-i386/build/i386/pkgverify-host \
    --current-key ../project9-i386/rootfs/etc/pkg/keys/current.pub
```

The trusted key must be the independently authenticated key in the operating
system source tree, not a key freshly downloaded from the repository. When a
stable channel is published, pass `--stable-key` with its own trusted key.
There is no need to access any private signing key. Signature, index grammar,
dependency graph, published key, archive size and archive digest are checked
before writing generated pages. Expiry is shown in UTC, even for expired
indexes; `pkg_add` enforces expiry and rollback state on the client.

## browse

- `index.html`: channel overview and basic package commands
- `current/index.html`, `stable/index.html`: architecture directories
- `current/i386/index.html`: metadata links and package list
- `current/i386/packages/index.html`: archive directory browsing
- `current/i386/info/NAME.html`: version, size, sha256, dependency and download details

Unpublished channels display a clear empty state rather than fictitious index
or archive links. Each listing supports previous and next navigation. Package
information (version, size, digest and dependencies) is derived from signed fields.
Optional `catalog.tsv` rows contain name, version, description and an HTTPS
source URL (or `-`), separated by literal tabs. These notes are clearly
marked as unsigned and only appear for matching published versions. Add
the exact source revision for any distributed GPL package. The browser's
find function works on the displayed page. The website does not establish
trust or change package manager behavior.

The generated HTML, `site.css`, and the `info` and `page-*.html` namespaces
are managed by the generator. Do not store unrelated pages there. The
script replaces generated pages and removes obsolete generated detail and
pagination pages. The `PACKAGES`, `PACKAGES.sig`, `*.pub` and `.tar.gz`
files are not modified. Run the generator after every repository publication,
then review `git status` and commit the signed files and catalog together.
Keep `.nojekyll` at the root. Do not commit private keys, host binaries or temporary build products.

## test

With the operating system's host `pkgverify` built, run:

```sh
python3 tools/check-site.py ../project9-i386/build/i386/pkgverify-host
```

The tests generate disposable signing keys and fixtures; they never use the
production private key or publish data. After deployment, check the page in
NetSurf, resize the window, open a package page and download the archive.
