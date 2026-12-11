\set VERBOSITY terse
CREATE ROLE elliva_app LOGIN;
GRANT SELECT ON cards TO elliva_app;
SET ROLE elliva_app;
SELECT count(*) FROM cards;
SELECT * FROM elliva_tde_list_global_key_providers();
SELECT elliva_tde_add_global_key_provider_file('evil', '/tmp/evil');
SELECT elliva_tde_set_principal_key('db-key-3', 'second-file');
SELECT * FROM elliva_tde_principal_key_info();
SELECT elliva_tde_test_page_encryption('cards');
-- harmless information stays available
SELECT elliva_tde_version();
RESET ROLE;
DROP OWNED BY elliva_app;
DROP ROLE elliva_app;
