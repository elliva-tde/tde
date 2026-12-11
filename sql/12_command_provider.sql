\set VERBOSITY terse
\getenv srcdir PG_ABS_SRCDIR
SELECT :'srcdir' || '/test/mock_kms.sh %o %k /tmp/elliva_tde_regress/kms' AS kms_cmd \gset
-- validation
SELECT elliva_tde_add_global_key_provider_command('bad-cmd', '/bin/true');
SELECT elliva_tde_add_global_key_provider_command('kms', :'kms_cmd');
SELECT provider_name, provider_type FROM elliva_tde_list_global_key_providers() ORDER BY 1;
-- create, duplicate, missing
SELECT elliva_tde_create_key('kms-key-1', 'kms');
SELECT elliva_tde_create_key('kms-key-1', 'kms');
SELECT elliva_tde_set_principal_key('no-such-key', 'kms');
-- rotate this database onto the KMS key: encrypted data stays readable
SELECT name, salary FROM emp WHERE id = 1;
SELECT elliva_tde_set_principal_key('kms-key-1', 'kms');
SELECT provider_name, key_name, rotation_pending FROM elliva_tde_principal_key_info();
SELECT elliva_tde_verify_principal_key();
\c
SELECT name, salary FROM emp WHERE id = 1;
-- a failing command is reported clearly
SELECT elliva_tde_add_global_key_provider_command('broken', '/bin/false %o %k');
SELECT elliva_tde_create_key('x', 'broken');
SELECT elliva_tde_add_global_key_provider_command('garbage', '/bin/echo not-a-key %o %k');
SELECT elliva_tde_set_principal_key('x', 'garbage');
SELECT elliva_tde_delete_global_key_provider('broken');
SELECT elliva_tde_delete_global_key_provider('garbage');
-- the provider in use cannot be removed
SELECT elliva_tde_delete_global_key_provider('kms');
