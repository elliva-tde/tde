\set VERBOSITY terse
SELECT * FROM elliva_tde_list_global_key_providers();
SELECT elliva_tde_add_global_key_provider_file('local-file', '/tmp/elliva_tde_regress/keys');
-- errors
SELECT elliva_tde_add_global_key_provider_file('local-file', '/tmp/elliva_tde_regress/other');
SELECT elliva_tde_add_global_key_provider_file('rel-path', 'keys/relative');
SELECT elliva_tde_add_global_key_provider_file('bad name!', '/tmp/x');
SELECT elliva_tde_add_global_key_provider_file('', '/tmp/x');
SELECT * FROM elliva_tde_list_global_key_providers();
-- keys
SELECT elliva_tde_create_key('db-key-1', 'local-file');
SELECT elliva_tde_create_key('db-key-1', 'local-file');
SELECT elliva_tde_create_key('db-key-2', 'no-such-provider');
SELECT elliva_tde_create_key('bad/key', 'local-file');
