# RPM spec for elliva_tde, PGDG-style: one package per PostgreSQL major version,
# installed into /usr/pgsql-<major>.  Build with packaging/build-rpm.sh.
#
# Copyright (c) 2026, Elliva Software Consulting
# Released under the PostgreSQL Licence; see LICENSE.

%{!?pgmajorversion: %global pgmajorversion 18}
%global pginstdir /usr/pgsql-%{pgmajorversion}
%global sname elliva_tde

Name:           %{sname}_%{pgmajorversion}
Version:        0.8.2
Release:        1%{?dist}
Summary:        Transparent data encryption for PostgreSQL %{pgmajorversion}
License:        PostgreSQL
URL:            https://github.com/elliva-tde/tde
Source0:        %{sname}-%{version}.tar.gz

BuildRequires:  postgresql%{pgmajorversion}-devel
BuildRequires:  openssl-devel
BuildRequires:  gcc
BuildRequires:  make
BuildRequires:  redhat-rpm-config
Requires:       postgresql%{pgmajorversion}-server
Requires:       openssl-libs
Recommends:     python3
Recommends:     postgresql%{pgmajorversion}-contrib

%description
elliva_tde encrypts PostgreSQL data at rest on the unmodified community server:
encrypted tables (elliva_heap) and encrypted column types (enc_*), per-database
keys from a key file, Vault, an HSM (PKCS#11), AWS KMS or Azure Key Vault, key
rotation, a hash-chained audit log of key operations, encrypted logical and
physical backups (elliva-backup.sh), a key inventory and a compliance report.

Support: Elliva Software Consulting, https://ellivainc.com

%prep
%setup -q -n %{sname}-%{version}

%build
PATH=%{pginstdir}/bin:$PATH %{__make} PG_CONFIG=%{pginstdir}/bin/pg_config with_llvm=no enable_rpath=no %{?_smp_mflags}

%install
%{__rm} -rf %{buildroot}
%{__mkdir_p} %{buildroot}%{pginstdir}/bin
PATH=%{pginstdir}/bin:$PATH %{__make} PG_CONFIG=%{pginstdir}/bin/pg_config with_llvm=no enable_rpath=no DESTDIR=%{buildroot} install

%post
echo "elliva_tde installed. Next: add elliva_tde to shared_preload_libraries and restart"
echo "PostgreSQL (see %{_docdir}/%{name}/runbook.md, Step 3)."

%files
%license LICENSE
%doc README.md CHANGELOG.md SECURITY.md CONTRIBUTING.md docs/runbook.md docs/threat-model.md docs/luks-runbook.md
%{pginstdir}/lib/%{sname}.so
%{pginstdir}/share/extension/%{sname}.control
%{pginstdir}/share/extension/%{sname}--*.sql
%{pginstdir}/bin/elliva_crypt
%{pginstdir}/bin/elliva-*.sh
%{pginstdir}/bin/elliva_bench_report.py

%changelog
* Fri Dec 11 2026 Elliva Software Consulting <https://ellivainc.com> - 0.8.2-1
- elliva_tde 0.8.2 (preview): AWS KMS and Azure Key Vault keys, encrypted
  backups, key inventory, advanced benchmark
