\set VERBOSITY terse
SELECT * FROM elliva_tde_principal_key_info();
SELECT elliva_tde_verify_principal_key();
CREATE TABLE cards (id int PRIMARY KEY, pan text);
INSERT INTO cards SELECT g, '4111-1111-1111-' || lpad(g::text, 4, '0') FROM generate_series(1, 500) g;
-- no principal key yet
SELECT elliva_tde_create_relation_key('cards');
SELECT elliva_tde_set_principal_key('missing-key', 'local-file');
SELECT elliva_tde_set_principal_key('db-key-1', 'missing-provider');
SELECT elliva_tde_set_principal_key('db-key-1', 'local-file');
SELECT provider_name, key_name, length(fingerprint) AS fp_len, set_at IS NOT NULL AS has_time,
       rotation_pending
  FROM elliva_tde_principal_key_info();
SELECT elliva_tde_verify_principal_key();
