\set VERBOSITY terse
SELECT elliva_tde_create_key('db-key-2', 'local-file');
SELECT fingerprint AS old_fp FROM elliva_tde_principal_key_info() \gset
SELECT elliva_tde_set_principal_key('db-key-2', 'local-file');
SELECT key_name, fingerprint <> :'old_fp' AS fp_changed, rotation_pending
  FROM elliva_tde_principal_key_info();
-- relation keys survive rotation (re-wrapped, not regenerated)
SELECT count(*) FROM elliva_tde_relation_keys();
SELECT elliva_tde_test_page_encryption('cards');
SELECT elliva_tde_test_page_encryption('cards_pkey');
-- setting the same key again is harmless
SELECT elliva_tde_set_principal_key('db-key-2', 'local-file');
SELECT elliva_tde_test_page_encryption('cards');
-- a provider in use cannot be deleted
SELECT elliva_tde_delete_global_key_provider('local-file');
-- second provider, rotate onto it, then the first can go
SELECT elliva_tde_add_global_key_provider_file('second-file', '/tmp/elliva_tde_regress/keys2');
SELECT elliva_tde_create_key('db-key-3', 'second-file');
SELECT elliva_tde_set_principal_key('db-key-3', 'second-file');
SELECT elliva_tde_test_page_encryption('cards');
SELECT elliva_tde_delete_global_key_provider('local-file');
SELECT provider_name FROM elliva_tde_list_global_key_providers();
-- other databases are separate: no principal key there
SELECT current_database() AS origdb \gset
CREATE DATABASE elliva_other;
\c elliva_other
CREATE EXTENSION elliva_tde;
SELECT count(*) FROM elliva_tde_principal_key_info();
SELECT count(*) FROM elliva_tde_relation_keys();
\c :origdb
DROP DATABASE elliva_other;
