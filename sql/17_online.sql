\set VERBOSITY terse
-- online conversion keeps the table's identity
CREATE TABLE oc_parent (id int PRIMARY KEY, name text);
INSERT INTO oc_parent SELECT g, 'p' || g FROM generate_series(1, 50) g;
CREATE TABLE oc (id bigint PRIMARY KEY, parent int REFERENCES oc_parent(id), amount numeric NOT NULL,
                 note text, gone int, made date DEFAULT date '2025-01-01');
ALTER TABLE oc DROP COLUMN gone;
CREATE INDEX oc_amount ON oc (amount);
CREATE UNIQUE INDEX oc_note ON oc (md5(note));
CREATE VIEW oc_view AS SELECT id, amount FROM oc WHERE amount > 990;
CREATE ROLE oc_reader;
GRANT SELECT ON oc TO oc_reader;
INSERT INTO oc (id, parent, amount, note)
  SELECT g, 1 + g % 50, g % 1000,
         CASE WHEN g % 200 = 0 THEN (SELECT string_agg(md5(i::text || g), '') FROM generate_series(1, 120) i) ELSE 'n' || g END
    FROM generate_series(1, 5000) g;
SELECT 'oc'::regclass::oid AS oid_before \gset
SELECT count(*), sum(amount), sum(length(note)) FROM oc;
-- what the planner says (fixed speed so the output is stable)
SELECT table_name, method, reason FROM elliva_tde_encrypt_plan(small_table_mb => 0, speed_mb_s => 10)
 WHERE table_name::text LIKE 'oc%' ORDER BY 1;
CALL elliva_tde_encrypt_table_online('oc', batch_blocks => 7);
SELECT 'oc'::regclass::oid = :oid_before AS same_oid;
SELECT amname FROM pg_class c JOIN pg_am a ON a.oid = c.relam WHERE c.oid = 'oc'::regclass;
\d oc
SELECT count(*), sum(amount), sum(length(note)) FROM oc;
SELECT count(*) FROM oc_view;
SET enable_seqscan = off;
SELECT id, amount FROM oc WHERE id = 4321;
SELECT count(*) FROM oc WHERE amount = 7;
SELECT id FROM oc WHERE md5(note) = md5('n77');
RESET enable_seqscan;
SET ROLE oc_reader;
SELECT count(*) FROM oc;
RESET ROLE;
INSERT INTO oc (id, parent, amount, note) VALUES (1, 1, 1, 'dup');
INSERT INTO oc (id, parent, amount, note) VALUES (9001, 999, 1, 'bad fk');
DELETE FROM oc_parent WHERE id = 3;
SELECT table_name, phase, copied_pct, lock_attempts FROM elliva_tde_conversion_progress WHERE table_name = 'oc';
SELECT count(*) AS helper_objects FROM pg_class
 WHERE relname LIKE 'elliva\_shadow\_%' OR relname LIKE 'elliva\_log\_%' OR relname LIKE 'elliva\_shidx\_%';
SELECT c2.relname = 'pg_toast_' || 'oc'::regclass::oid AS toast_named_after_table
  FROM pg_class c JOIN pg_class c2 ON c2.oid = c.reltoastrelid WHERE c.oid = 'oc'::regclass;
-- refused cases
CREATE TABLE oc_nopk (a int);
CALL elliva_tde_encrypt_table_online('oc_nopk');
CREATE TABLE oc_gin (id int PRIMARY KEY, t text);
CREATE INDEX oc_gin_t ON oc_gin USING gin (to_tsvector('simple', t));
CALL elliva_tde_encrypt_table_online('oc_gin');
CALL elliva_tde_encrypt_table_online('oc');
-- an unfinished conversion: TRUNCATE is blocked, abort cleans up
CREATE TABLE oc2 (id int PRIMARY KEY, v text);
INSERT INTO oc2 SELECT g, 'v' || g FROM generate_series(1, 100) g;
SELECT elliva_tde_online_prepare('oc2');
INSERT INTO oc2 VALUES (101, 'during');
DO $$ DECLARE n bigint; BEGIN
  EXECUTE format('SELECT count(*) FROM %s', (SELECT log::regclass FROM elliva_tde_conversions WHERE table_name = 'oc2')) INTO n;
  RAISE NOTICE 'rows in change log: %', n;
END $$;
TRUNCATE oc2;
CALL elliva_tde_encrypt_table_online_abort('oc2');
SELECT phase FROM elliva_tde_conversions WHERE table_name = 'oc2';
SELECT tgname FROM pg_trigger WHERE tgrelid = 'oc2'::regclass;
TRUNCATE oc2;
-- pg_repack's copy of an encrypted table is refused
CREATE SCHEMA repack;
DO $$ BEGIN
  EXECUTE format('CREATE TABLE repack.table_%s AS SELECT * FROM oc WITH NO DATA', 'oc'::regclass::oid);
END $$;
DROP SCHEMA repack;
DROP VIEW oc_view;
DROP TABLE oc, oc_parent, oc_nopk, oc_gin, oc2;
REVOKE ALL ON SCHEMA public FROM oc_reader;
DROP ROLE oc_reader;
