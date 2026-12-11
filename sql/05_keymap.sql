\set VERBOSITY terse
SELECT count(*) FROM elliva_tde_relation_keys();
SELECT elliva_tde_test_page_encryption('cards');
SELECT elliva_tde_create_relation_key('cards');
SELECT elliva_tde_create_relation_key('cards');
SELECT elliva_tde_create_relation_key('cards_pkey');
SELECT count(*) FROM elliva_tde_relation_keys();
SELECT k.relfilenode = pg_relation_filenode('cards') AS table_key
  FROM elliva_tde_relation_keys() k ORDER BY k.relfilenode LIMIT 1;
SELECT elliva_tde_test_page_encryption('cards');
SELECT elliva_tde_test_page_encryption('cards_pkey');
-- objects without storage are refused
CREATE VIEW v_cards AS SELECT * FROM cards;
SELECT elliva_tde_create_relation_key('v_cards');
-- delete
CREATE TABLE scratch (x int);
INSERT INTO scratch VALUES (1);
SELECT elliva_tde_create_relation_key('scratch');
SELECT elliva_tde_delete_relation_key('scratch');
SELECT elliva_tde_delete_relation_key('scratch');
SELECT count(*) FROM elliva_tde_relation_keys();
