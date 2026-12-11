\set VERBOSITY terse
SET datestyle = 'ISO, YMD';
-- encrypted table: every column of every type
CREATE TABLE eh (id int PRIMARY KEY, a int8, f float8, n numeric, s text, v varchar(20), b bool,
  u uuid, d date, ts timestamp, j jsonb, by bytea, arr int[], ip inet, big text) USING elliva_heap;
\d eh
INSERT INTO eh SELECT g, g*1000, g/4.0, g*1.5, 's'||g, 'v'||g, g%2=0,
  md5(g::text)::uuid, date '2024-01-01'+g, timestamp '2024-01-01'+g*interval '1h',
  jsonb_build_object('k', g), decode(md5(g::text),'hex'), ARRAY[g,g+1], ('10.0.0.'||(g%250))::inet,
  CASE WHEN g % 100 = 0 THEN (SELECT string_agg(md5(i::text || g), '') FROM generate_series(1, 300) i) END
  FROM generate_series(1,2000) g;
INSERT INTO eh (id) VALUES (5000);
SELECT count(*), sum(a), count(big), sum(length(big)) FROM eh;
SELECT id, a, f, n, s, v, b, d, ts, j, by, arr, ip FROM eh WHERE id IN (7, 5000) ORDER BY id;
-- indexes become elliva_btree
CREATE INDEX eh_a ON eh (a);
CREATE INDEX eh_s ON eh (s);
CREATE INDEX eh_multi ON eh (b, d DESC);
CREATE INDEX eh_lower ON eh (lower(s)) WHERE id < 1000;
CREATE INDEX eh_hash ON eh USING hash (u);
SELECT * FROM elliva_tde_heap_tables() WHERE table_name = 'eh'::regclass;
SET enable_seqscan = off;
SELECT id FROM eh WHERE a = 7000;
SELECT id FROM eh WHERE a = 7000::int4;
SELECT count(*) FROM eh WHERE a BETWEEN 100000 AND 200000;
SELECT id FROM eh WHERE s = 's1234';
SELECT count(*) FROM eh WHERE s > 's1990' AND s < 's1999';
SELECT count(*) FROM eh WHERE b AND d >= date '2029-01-01';
SELECT count(*) FROM eh WHERE d > '2024-02-01' AND b;
SELECT count(*) FROM eh WHERE b IS NULL;
SELECT id FROM eh WHERE lower(s) = 's77' AND id < 1000;
SELECT id FROM eh WHERE u = md5('99')::uuid;
SELECT id FROM eh WHERE id IN (3, 77, 1500) ORDER BY id;
SELECT count(*) FROM eh WHERE id > 10 AND id > 1990;
SELECT count(*) FROM eh WHERE id >= 1 AND id < 3 AND id <= 100;
SELECT max(id), min(id) FROM eh;
SELECT id FROM eh WHERE d = timestamp '2024-01-11';
EXPLAIN (costs off) SELECT id FROM eh WHERE id = 42;
RESET enable_seqscan;
-- writes
UPDATE eh SET s = 'changed', a = -1 WHERE id = 10;
SET enable_seqscan = off;
SELECT id, s FROM eh WHERE a = -1;
SELECT id FROM eh WHERE s = 's10';
RESET enable_seqscan;
INSERT INTO eh (id, s) VALUES (10, 'dup');
BEGIN; DELETE FROM eh WHERE id <= 5; SAVEPOINT x; UPDATE eh SET s = 'zz' WHERE id = 6; ROLLBACK TO x;
SELECT count(*) FROM eh; ROLLBACK;
SELECT count(*), max(s) FILTER (WHERE id = 6) FROM eh;
SELECT id, s FROM eh WHERE id = 2 FOR UPDATE;
COPY (SELECT id, s FROM eh WHERE id < 4 ORDER BY id) TO STDOUT;
CREATE TABLE eh2 (id int PRIMARY KEY, s text) USING elliva_heap;
COPY eh2 FROM STDIN;
1	one
2	two
\.
-- DDL
ALTER TABLE eh2 ADD COLUMN c int;
ALTER TABLE eh2 ADD COLUMN r int DEFAULT 7;
ALTER TABLE eh2 ALTER COLUMN s TYPE varchar(10);
ALTER TABLE eh2 DROP COLUMN c;
SELECT * FROM eh2 ORDER BY id;
VACUUM eh;
VACUUM FULL eh2;
SELECT * FROM eh2 WHERE id = 1;
ANALYZE eh;
SELECT reltuples FROM pg_class WHERE relname = 'eh';
SELECT count(*) AS sample_values_stored FROM pg_stats WHERE tablename = 'eh';
-- refused
CLUSTER eh2 USING eh2_pkey;
CREATE INDEX CONCURRENTLY eh2_s ON eh2 (s);
CREATE INDEX eh2_gin ON eh2 USING gin (to_tsvector('simple', s));
CREATE INDEX eh2_inc ON eh2 (id) INCLUDE (s);
CREATE TABLE plain_t (id int);
CREATE INDEX plain_t_e ON plain_t USING elliva_btree (id);
REINDEX TABLE eh2;
TRUNCATE eh2;
INSERT INTO eh2 (id, s) VALUES (9, 'nine');
SELECT * FROM eh2;
CREATE MATERIALIZED VIEW ehmv USING elliva_heap AS SELECT id, s FROM eh WHERE id < 50;
REFRESH MATERIALIZED VIEW ehmv;
SELECT count(*) FROM ehmv;
CREATE TEMP TABLE eht (x int PRIMARY KEY) USING elliva_heap;
INSERT INTO eht SELECT generate_series(1, 10);
SELECT sum(x) FROM eht WHERE x > 5;
-- no decrypt privilege is needed: access is by table privileges, as with any table
CREATE ROLE eh_reader;
GRANT SELECT ON eh TO eh_reader;
SET ROLE eh_reader;
SELECT s FROM eh WHERE id = 3;
SELECT s FROM eh2;
RESET ROLE;
REVOKE SELECT ON eh FROM eh_reader;
DROP ROLE eh_reader;
-- converting an existing table (indexes and a foreign key pointing at it stay)
CREATE TABLE acct (id int PRIMARY KEY, owner text UNIQUE, bal numeric);
CREATE INDEX acct_bal ON acct (bal);
CREATE TABLE acct_tx (id int PRIMARY KEY, acct_id int REFERENCES acct(id), amt numeric);
INSERT INTO acct SELECT g, 'owner'||g, g*10 FROM generate_series(1, 300) g;
INSERT INTO acct_tx SELECT g, (g % 300) + 1, g FROM generate_series(1, 600) g;
ALTER TABLE acct SET ACCESS METHOD elliva_heap;
SELECT elliva_tde_heap_encrypt_table('acct');
SELECT * FROM elliva_tde_heap_tables() WHERE table_name = 'acct'::regclass;
SELECT attname, format_type(atttypid, atttypmod) FROM pg_attribute WHERE attrelid = 'acct_bal'::regclass;
SET enable_seqscan = off;
SELECT id, owner, bal FROM acct WHERE owner = 'owner77';
RESET enable_seqscan;
INSERT INTO acct_tx VALUES (5000, 9999, 1);
DELETE FROM acct WHERE id = 78;
INSERT INTO acct VALUES (300, 'x', 0);
ALTER TABLE acct SET ACCESS METHOD heap;
SELECT elliva_tde_heap_decrypt_table('acct');
SELECT * FROM elliva_tde_heap_tables() WHERE table_name = 'acct'::regclass;
\d acct
SELECT count(*), sum(bal) FROM acct;
-- data-key rotation: VACUUM FULL with reencrypt_all re-encrypts rows and index keys
CREATE TABLE rot (id int PRIMARY KEY, s text) USING elliva_heap;
INSERT INTO rot SELECT g, 's'||g FROM generate_series(1, 300) g;
SELECT elliva_tde_rotate_data_key() > 0 AS rotated;
SELECT max(generation) AS current_gen FROM elliva_tde_data_keys() \gset
UPDATE rot SET s = s || '!' WHERE id <= 3;
SELECT generation = :current_gen AS is_current, sum(items) > 0 AS used FROM elliva_tde_heap_generations('rot') GROUP BY 1 ORDER BY 1;
SET elliva_tde.reencrypt_all = on;
VACUUM FULL rot;
RESET elliva_tde.reencrypt_all;
SELECT generation = :current_gen AS is_current FROM elliva_tde_heap_generations('rot');
SET enable_seqscan = off;
SELECT id, s FROM rot WHERE id = 2;
SELECT count(*) FROM rot WHERE s LIKE '%!';
RESET enable_seqscan;
DROP TABLE rot, eh2, plain_t, acct_tx, acct;
DROP MATERIALIZED VIEW ehmv;
