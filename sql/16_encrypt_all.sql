\set VERBOSITY terse
-- every new table becomes elliva_heap
SET elliva_tde.encrypt_all_tables = on;
CREATE TABLE ea1 (id int PRIMARY KEY, s text);
CREATE TABLE ea2 (id int) USING heap;
CREATE TABLE ea3 AS SELECT 1 AS x;
SELECT 2 AS y INTO ea4;
CREATE MATERIALIZED VIEW ea5 AS SELECT 1 AS x;
CREATE TABLE ea6 (id int, k int) PARTITION BY RANGE (k);
CREATE TABLE ea6_1 PARTITION OF ea6 FOR VALUES FROM (0) TO (10);
CREATE TEMP TABLE ea7 (x int);
CREATE SCHEMA ea_s CREATE TABLE ea8 (x int);
SET default_table_access_method = heap;
CREATE TABLE ea9 (x int);
RESET default_table_access_method;
SELECT c.relname, a.amname FROM pg_class c JOIN pg_am a ON a.oid = c.relam
 WHERE c.relname IN ('ea1','ea3','ea4','ea5','ea6_1','ea7','ea8','ea9') ORDER BY 1;
\d ea1
ALTER TABLE ea1 SET ACCESS METHOD heap;
SELECT elliva_tde_heap_decrypt_table('ea1');
RESET elliva_tde.encrypt_all_tables;
-- converting a whole database
CREATE TABLE ep1 (id int PRIMARY KEY, s text);
CREATE INDEX ON ep1 (s);
INSERT INTO ep1 SELECT g, 's' || g FROM generate_series(1, 100) g;
CREATE TABLE ep2 (id int, doc text);
CREATE INDEX ep2_gin ON ep2 USING gin (to_tsvector('simple', doc));
SELECT table_name, access_method FROM elliva_tde_unencrypted_tables()
 WHERE table_name::text LIKE 'ep%' ORDER BY 1;
SELECT table_name, status, detail FROM elliva_tde_encrypt_database()
 WHERE table_name::text LIKE 'ep%' ORDER BY 1;
SELECT table_name, access_method FROM elliva_tde_unencrypted_tables()
 WHERE table_name::text LIKE 'ep%' ORDER BY 1;
SET enable_seqscan = off;
SELECT id FROM ep1 WHERE s = 's42';
RESET enable_seqscan;
DROP TABLE ea1, ea3, ea4, ea6, ea9, ep1, ep2;
DROP MATERIALIZED VIEW ea5;
DROP SCHEMA ea_s CASCADE;
