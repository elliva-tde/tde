# elliva_tde - Transparent Data Encryption for PostgreSQL
# Copyright (c) 2026, Elliva Software Consulting
# Released under the PostgreSQL Licence; see LICENSE.
#
# Build:    make PG_CONFIG=/usr/elliva-pgsql-17/bin/pg_config
# Install:  make PG_CONFIG=... install
# Test:     make PG_CONFIG=... test      (installs nothing; starts a temporary server; run as a non-root user
#                                         after `make install`)

MODULE_big = elliva_tde
OBJS = \
	src/elliva_tde.o \
	src/crypto.o \
	src/keyring.o \
	src/principal_key.o \
	src/keymap.o \
	src/sql_api.o \
	src/enc_types.o src/elliva_heap.o src/elliva_btree.o src/elliva_utility.o src/elliva_convert.o src/audit.o src/pkcs11.o src/kmsenv.o src/inventory.o

EXTENSION = elliva_tde
DATA = elliva_tde--0.1.sql elliva_tde--0.2.sql elliva_tde--0.3.sql elliva_tde--0.4.sql elliva_tde--0.5.sql elliva_tde--0.6.sql elliva_tde--0.7.sql elliva_tde--0.8.sql elliva_tde--0.1--0.2.sql elliva_tde--0.2--0.3.sql elliva_tde--0.3--0.4.sql elliva_tde--0.4--0.5.sql elliva_tde--0.5--0.6.sql elliva_tde--0.6--0.7.sql elliva_tde--0.7--0.8.sql elliva_tde--0.8.2.sql elliva_tde--0.8--0.8.2.sql
PGFILEDESC = "elliva_tde - transparent data encryption for PostgreSQL"

PG_CPPFLAGS = -I$(srcdir)/include
SHLIB_LINK = -lcrypto -ldl

REGRESS = 01_setup 02_selftest 03_providers 04_principal_key 05_keymap 06_rotation 07_security 08_enc_types 09_enc_privileges 10_enc_rotation 11_enc_more 12_command_provider 13_data_key_rotation 14_compat_view 15_elliva_heap 16_encrypt_all 17_online 18_audit_officer
REGRESS_OPTS = --temp-instance=./tmp_check --temp-config=$(srcdir)/test/regress.conf --load-extension=elliva_tde

EXTRA_CLEAN = tmp_check results regression.diffs regression.out tools/elliva_crypt

# command-line tools installed next to psql
TOOL_SCRIPTS = tools/elliva-backup.sh tools/elliva-benchmark.sh tools/elliva-benchmark-advanced.sh tools/elliva_bench_report.py tools/elliva-compliance-report.sh \
	tools/elliva-encrypt-instance.sh tools/elliva-keyprovider-vault.sh tools/elliva-kms-aws.sh \
	tools/elliva-kms-azure.sh tools/elliva-keyprovider-aws-secrets.sh tools/elliva-keyprovider-azure-secrets.sh

PG_CONFIG ?= pg_config
PGXS := $(shell $(PG_CONFIG) --pgxs)
include $(PGXS)

# Rebuild every object when a header changes (PGDG builds have no automatic
# dependency tracking, so an upgrade unpacked over an old tree would otherwise
# keep objects compiled against the old version header).
$(OBJS): $(wildcard $(srcdir)/include/*.h)

# elliva_crypt: streaming encryption for backups (a plain program, not part of the module)
all: tools/elliva_crypt
tools/elliva_crypt: tools/elliva_crypt.c
	$(CC) -O2 -Wall -o $@ $< -lcrypto

install: install-tools
.PHONY: install-tools
install-tools: tools/elliva_crypt
	$(INSTALL_PROGRAM) tools/elliva_crypt '$(DESTDIR)$(bindir)/elliva_crypt'
	for f in $(TOOL_SCRIPTS); do $(INSTALL_SCRIPT) $(srcdir)/$$f '$(DESTDIR)$(bindir)/'; done

# `make test`: run the regression suite on a temporary server.
.PHONY: test
test: all
	rm -rf /tmp/elliva_tde_regress && mkdir -m 700 /tmp/elliva_tde_regress
	$(pg_regress_installcheck) $(REGRESS_OPTS) $(REGRESS)

# `make installcheck` runs the same suite: start from an empty key folder too
installcheck: regress-keys
.PHONY: regress-keys
regress-keys:
	rm -rf /tmp/elliva_tde_regress && mkdir -m 700 /tmp/elliva_tde_regress
