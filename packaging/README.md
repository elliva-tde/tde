# Packaging elliva_tde as RPMs and publishing a yum repository

Customers install elliva_tde like any PGDG extension:

```bash
sudo curl -o /etc/yum.repos.d/elliva-tde.repo https://elliva-tde.github.io/yum/elliva-tde.repo
sudo dnf install elliva_tde_18
```

The package is named `elliva_tde_<PostgreSQL major>` (PGDG convention), installs into
`/usr/pgsql-<major>`, and needs the PGDG `postgresql<major>-server` package.

## 1. Build the RPM (once per release, per EL version)

On a build server with the same EL major version as the customers (EL 9 and/or EL 10)
and the PGDG repository enabled, as a normal user:

```bash
git clone git@github.com:elliva-tde/tde.git && cd tde
packaging/build-rpm.sh /path/to/elliva_tde-0.8.2.tar.gz 18
```

Result: `~/rpmbuild/RPMS/x86_64/elliva_tde_18-0.8.2-1.el10.x86_64.rpm` (and the SRPM).

Test it on a clean server before publishing:

```bash
sudo dnf install ~/rpmbuild/RPMS/x86_64/elliva_tde_18-0.8.2-1.el*.x86_64.rpm
ls /usr/pgsql-18/bin | grep elliva
```

## 2. One-time: signing key and repository

Packages are signed so customers can verify they come from Elliva.

```bash
# signing key: keep the private key off shared servers and back it up safely
gpg --quick-generate-key "Elliva Software Consulting" rsa4096 sign 5y
gpg --list-secret-keys "Elliva Software Consulting"
```

On GitHub, in the `elliva-tde` organisation:

1. Create a public repository **`yum`**.
2. **Settings → Pages**: Source **Deploy from a branch**, branch **main**, folder **/ (root)**.
   The repository is then served at `https://elliva-tde.github.io/yum/`.

## 3. Publish (each release)

```bash
git clone git@github.com:elliva-tde/yum.git ~/yum
packaging/publish-yum-repo.sh ~/yum 10 ~/rpmbuild/RPMS/x86_64/elliva_tde_18-0.8.2-1.el10.x86_64.rpm
cd ~/yum && git add -A && git commit -m "elliva_tde 0.8.2 for EL10" && git push
```

Repeat with `9` and an EL 9 build for EL 9 customers. GitHub Pages updates within a
minute or two.

## 4. Check as a customer would

On a clean server with the PGDG repository enabled:

```bash
sudo curl -o /etc/yum.repos.d/elliva-tde.repo https://elliva-tde.github.io/yum/elliva-tde.repo
sudo dnf makecache --repo elliva-tde      # asks once to import the Elliva GPG key: answer y
dnf list available 'elliva_tde*'
sudo dnf install -y elliva_tde_18
```

Then continue with the customer runbook, Step 3 (load it into PostgreSQL).

## Later: the official PostgreSQL (PGDG) repository

Once elliva_tde has some public use, it can be proposed to the PGDG yum repository
(https://yum.postgresql.org), so it installs with no extra repository file. The PGDG
maintainers decide what they package; ask on the pgsql-pkg-yum mailing list.

Support: Elliva Software Consulting, https://ellivainc.com
