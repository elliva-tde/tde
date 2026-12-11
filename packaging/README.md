# Packaging elliva_tde: RPMs and the yum repository

This is for maintainers. Customers only need the three commands in the main
README ("Install with yum / dnf").

| File | What it does |
|---|---|
| `rpm/elliva_tde.spec` | RPM spec. Package `elliva_tde_<PG major>` (PGDG naming), installs into `/usr/pgsql-<major>`, needs `postgresql<major>-server` |
| `build-all-el.sh` | Builds the RPM for EL 8, 9 and 10 on one server (with `mock`), signs and publishes them |
| `build-rpm.sh` | Builds the RPM for the EL version of the server it runs on |
| `publish-yum-repo.sh` | Signs RPMs, adds them to the yum repository, writes `elliva-tde.repo` and the public key |

The yum repository is the GitHub repository `elliva-tde/yum`, served by GitHub Pages
at https://elliva-tde.github.io/yum. Layout: `el/<8|9|10>/x86_64/*.rpm` + `repodata/`.

## One-time setup

Build server: any EL 10 (or EL 9) server, as a normal user (not root), with `sudo`.

**1. Signing key.** Packages are signed so customers can check they come from Elliva.

```bash
gpg --quick-generate-key "Elliva Software Consulting" rsa4096 sign 5y
# back up the private key and its passphrase OFF this server (password manager / safe):
gpg --export-secret-keys --armor "Elliva Software Consulting" > elliva-signing-key-PRIVATE.asc
```

Do not commit the private key anywhere. If it is lost, future updates cannot be signed
with the same key and every customer has to import a new one.

**2. Repository on GitHub.** In the `elliva-tde` organisation:

1. Create a public repository **`yum`** (tick "Add a README").
2. **Settings → Pages**: Source **Deploy from a branch**, branch **main**, folder **/ (root)**.
3. The SSH key of the build server needs write access to it
   (**Settings → Deploy keys → Add**, tick **Allow write access**).

```bash
git clone git@github.com:elliva-tde/yum.git ~/yum
```

## Each release

**1. Make the source tarball** (from the release tag of this repository):

```bash
git clone git@github.com:elliva-tde/tde.git ~/release/tde && cd ~/release/tde
git archive --format=tar.gz --prefix=elliva_tde-0.8.2/ -o ~/elliva_tde-0.8.2.tar.gz v0.8.2
```

The spec's `Version:` must match the tarball version.

**2. Build and publish for EL 8, 9 and 10:**

```bash
cd ~/release/tde
packaging/build-all-el.sh ~/elliva_tde-0.8.2.tar.gz ~/yum 18
```

- First run only: it installs `mock`, adds you to the `mock` group and stops.
  Run `newgrp mock` (or log in again) and run the same command again.
- It asks for the GPG passphrase to sign the packages.
- If one EL version fails, the others are still published; logs are in
  `~/elliva-rpms/el<N>/build.log` and `root.log`.
- Only some versions: `ELLIVA_EL_VERSIONS="9 10" packaging/build-all-el.sh ...`

**3. Push the repository:**

```bash
cd ~/yum && git add -A && git commit -m "elliva_tde 0.8.2" && git push
```

GitHub Pages updates within 1–2 minutes. Check:

```bash
for el in 8 9 10; do
  echo -n "EL$el: "; curl -s -o /dev/null -w "%{http_code}\n" \
    https://elliva-tde.github.io/yum/el/$el/x86_64/repodata/repomd.xml
done                                                    # expect 200 for each
```

**4. Test as a customer** on a clean server, with the commands from the main README,
then `rpm -ql elliva_tde_18` and `CREATE EXTENSION elliva_tde;`.

**5. GitHub release.** In `elliva-tde/tde`: **Releases → Draft a new release**, tag
`v0.8.2`, attach the tarball, its `.sha256` and the RPMs from `~/elliva-rpms/el*/`.

## Building on one server for its own EL version only

```bash
packaging/build-rpm.sh ~/elliva_tde-0.8.2.tar.gz 18
packaging/publish-yum-repo.sh ~/yum "$(rpm -E %rhel)" ~/rpmbuild/RPMS/x86_64/elliva_tde_18-0.8.2-1.el*.x86_64.rpm
```

An RPM only runs on the EL version it was built for (EL 10 build on EL 10, and so on).

## Troubleshooting

| Problem | Cause and fix |
|---|---|
| `404 ... el/9/x86_64/repodata/repomd.xml` on a customer server | No package published yet for that EL version: build and publish it |
| `check-rpaths ... invalid runpath` | Old spec: build with `enable_rpath=no` (already in the current spec) |
| `cp: cannot stat ... .rpm` in publish | Wrong path, or the RPM was built on a different server: check with `ls ~/rpmbuild/RPMS/x86_64/` or `~/elliva-rpms/` |
| `Permission denied (publickey)` on `git push` to `yum` | The deploy key has no write access to the `yum` repository |
| Customer: `nothing provides postgresql18-server` | PGDG repository missing on the customer server (main README, step 1) |
| Customer: GPG check fails | `sudo rpm --import https://elliva-tde.github.io/yum/RPM-GPG-KEY-elliva` and retry |

## Later: the official PostgreSQL (PGDG) repository

Once elliva_tde has some public use, it can be proposed to the PGDG yum repository
(https://yum.postgresql.org), so it installs with no extra repository file. The PGDG
maintainers decide what they package; ask on the pgsql-pkg-yum mailing list.

Support: Elliva Software Consulting, https://ellivainc.com
