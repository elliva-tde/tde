# Contributing to elliva_tde

Thank you for helping. Bug reports, tests, documentation and code are all welcome.

1. **Discuss first** for anything larger than a small fix: open an issue describing the change.
2. **Security problems** go through `SECURITY.md`, never a public issue.
3. **Build and test** before sending a change (as a non-root user):

   ```bash
   make PG_CONFIG=/usr/pgsql-18/bin/pg_config with_llvm=no
   make PG_CONFIG=/usr/pgsql-18/bin/pg_config with_llvm=no install     # as root
   make PG_CONFIG=/usr/pgsql-18/bin/pg_config with_llvm=no test
   test/file_tests.sh /usr/pgsql-18/bin
   test/cloud_backup_tests.sh /usr/pgsql-18/bin
   test/crypt_tests.sh $PWD/tools/elliva_crypt
   test/release_tests.sh /usr/pgsql-18/bin
   ```

   Every suite must end with 0 failures. Add tests for new behaviour.
4. **Style:** C follows PostgreSQL coding conventions (pgindent style, tabs); SQL changes go
   through `tools/gen_enc_types_sql.py`, never by editing the generated `elliva_tde--*.sql` files.
5. **Licence:** by contributing you agree that your contribution is released under the
   project licence (`LICENSE`, PostgreSQL Licence).

Commercial support, consulting and custom features: Elliva Software Consulting,
https://ellivainc.com
