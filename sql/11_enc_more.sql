\set VERBOSITY terse
-- new types in 0.3
CREATE TABLE more (
  id   int PRIMARY KEY,
  doc  enc_jsonb,
  pic  enc_bytea,
  ok   enc_bool,
  score enc_float8,
  u    enc_uuid,
  ts   enc_timestamptz
);
INSERT INTO more VALUES
  (1, '{"b": 2, "a": 1}', '\x00ff00', true,  0.1, 'a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11', '2026-12-07 10:00+05:30'),
  (2, '{"x": [1,2,3]}',   '\x',       false, -2.5e10, '00000000-0000-0000-0000-000000000000', '2000-01-01 00:00 UTC'),
  (3, 'null',             NULL,       NULL,  'NaN', NULL, 'infinity');
SET timezone = 'UTC';
SELECT * FROM more ORDER BY id;
RESET timezone;
-- operators through the base types
SELECT doc->>'a' AS a, doc ? 'b' AS has_b, length(pic) AS bytes, NOT ok AS not_ok,
       score * 10 AS s10, u::text AS u_text
  FROM more WHERE id = 1;
SELECT id FROM more WHERE doc = '{"a":1,"b":2}';          -- jsonb equality ignores key order
SELECT id FROM more WHERE ok = 'false';
SELECT id FROM more WHERE score < '0' ORDER BY id;
SELECT id FROM more WHERE u = 'a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11';
SELECT id FROM more WHERE ts < '2001-01-01' ORDER BY id;
SELECT id FROM more WHERE pic = '\x00ff00';
-- float8 keeps full precision whatever extra_float_digits says
SET extra_float_digits = -10;
INSERT INTO more (id, score) VALUES (4, 0.30000000000000004);
RESET extra_float_digits;
SELECT score FROM more WHERE id = 4;
-- invalid input
SELECT '{bad json'::enc_jsonb;
SELECT 'not-a-uuid'::enc_uuid;
SELECT 'maybe'::enc_bool;
-- indexes
CREATE INDEX ON more USING hash (u);
CREATE INDEX ON more (ts);
SET enable_seqscan = off;
EXPLAIN (COSTS OFF) SELECT id FROM more WHERE u = '00000000-0000-0000-0000-000000000000';
SELECT id FROM more WHERE u = '00000000-0000-0000-0000-000000000000';
RESET enable_seqscan;

-- per-row encryption: a constant written to many rows gets a different ciphertext per row
CREATE TABLE rr (id int, name enc_varchar(20), status enc_text);
SELECT tgname FROM pg_trigger WHERE tgrelid = 'rr'::regclass;
INSERT INTO rr SELECT g, 'manu', 'active' FROM generate_series(1, 50) g;
SELECT count(DISTINCT name::bytea) AS distinct_name, count(DISTINCT status::bytea) AS distinct_status FROM rr;
UPDATE rr SET status = 'blocked' WHERE id <= 30;
SELECT count(DISTINCT status::bytea) AS distinct_status, count(*) FILTER (WHERE status = 'blocked') AS blocked FROM rr;
-- alternating constants are caught too
INSERT INTO rr SELECT g, CASE WHEN g % 2 = 0 THEN 'even' ELSE 'odd' END FROM generate_series(51, 70) g;
SELECT count(DISTINCT name::bytea) FROM rr WHERE id > 50;
-- table created by CREATE TABLE AS is protected afterwards
CREATE TABLE rr_copy AS SELECT * FROM rr;
SELECT tgname FROM pg_trigger WHERE tgrelid = 'rr_copy'::regclass;
-- ALTER TABLE adding an encrypted column protects a plain table
CREATE TABLE late (id int);
SELECT count(*) FROM pg_trigger WHERE tgrelid = 'late'::regclass;
ALTER TABLE late ADD COLUMN secret enc_text;
SELECT count(*) FROM pg_trigger WHERE tgrelid = 'late'::regclass;

-- re-encrypt a table that has repeated ciphertext (e.g. written before 0.3)
CREATE TABLE legacy (id int, v enc_text);
ALTER TABLE legacy DISABLE TRIGGER zzz_elliva_tde_rerandomize;
INSERT INTO legacy SELECT g, 'same' FROM generate_series(1, 20) g;
ALTER TABLE legacy ENABLE TRIGGER zzz_elliva_tde_rerandomize;
SELECT count(DISTINCT v::bytea) AS before FROM legacy;
SELECT elliva_tde_reencrypt_table('legacy');
SELECT count(DISTINCT v::bytea) AS after, count(*) FILTER (WHERE v = 'same') AS readable FROM legacy;

-- table-level encryption
CREATE TABLE customers (
  id      int PRIMARY KEY,
  email   text UNIQUE,
  name    varchar(40),
  salary  numeric(10,2),
  active  boolean DEFAULT true,
  joined  timestamptz,
  score   real,
  tags    text[]
);
INSERT INTO customers VALUES (1, 'a@x.com', 'Asha', 1000.50, true, '2024-01-01 UTC', 4.5, '{vip}'),
                             (2, 'b@x.com', 'Ravi', 2000,    false, '2025-06-01 UTC', 3,  NULL);
SELECT elliva_tde_encrypt_table('customers', preview => true);
SELECT format_type(atttypid, atttypmod) FROM pg_attribute
 WHERE attrelid = 'customers'::regclass AND attname = 'name';      -- unchanged by preview
SELECT elliva_tde_encrypt_table('customers') IS NOT NULL AS done;
SELECT attname, format_type(atttypid, atttypmod) FROM pg_attribute
 WHERE attrelid = 'customers'::regclass AND attnum > 0 ORDER BY attnum;
SELECT tgname FROM pg_trigger WHERE tgrelid = 'customers'::regclass;
SET timezone = 'UTC';
SELECT * FROM customers ORDER BY id;
RESET timezone;
INSERT INTO customers (id, email, name) VALUES (3, 'c@x.com', 'Meera');
SELECT active FROM customers WHERE id = 3;                         -- default still works
SELECT elliva_tde_encrypt_table('customers');                      -- nothing left
SELECT elliva_tde_encrypt_table('customers', include_keys => true) IS NOT NULL AS keys_done;
SELECT format_type(atttypid, atttypmod) FROM pg_attribute
 WHERE attrelid = 'customers'::regclass AND attname IN ('id', 'email') ORDER BY attnum;
INSERT INTO customers (id, email) VALUES (4, 'a@x.com');            -- unique still enforced
SELECT id FROM customers WHERE id = '2';
