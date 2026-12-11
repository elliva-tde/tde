#!/bin/bash
# Online conversion under concurrent writes, compared row by row with a reference copy (scratch cluster from /tmp/scratch.sh layout).
B=/usr/lib/postgresql/16/bin; P="$B/psql -h /tmp/eh -p 55499 -d postgres -X"
/tmp/scratch.sh >/dev/null
$P -q <<'SQL'
CREATE TABLE t (id bigint PRIMARY KEY, a int, s text, d date, gone int);
ALTER TABLE t DROP COLUMN gone;
CREATE INDEX t_a ON t (a);
INSERT INTO t SELECT g, g % 1000, 'r' || g, date '2024-01-01' + g % 400 FROM generate_series(1, 400000) g;
CREATE TABLE ref AS SELECT * FROM t;   -- plain reference copy
ALTER TABLE ref ADD PRIMARY KEY (id);
SQL
# each writer changes t and ref in the same transaction: inserts, updates, key changes, deletes
for w in 1 2 3 4 5 6; do
  ( for i in $(seq 1 120); do
      $P -q -c "BEGIN;
        INSERT INTO t   SELECT 2000000 + $w*100000 + $i*100 + g, g, 'new', current_date FROM generate_series(1,20) g;
        INSERT INTO ref SELECT 2000000 + $w*100000 + $i*100 + g, g, 'new', current_date FROM generate_series(1,20) g;
        UPDATE t   SET a = a + 1, s = s || 'u' WHERE id % 613 = ($w*7 + $i) % 613 AND id < 400000;
        UPDATE ref SET a = a + 1, s = s || 'u' WHERE id % 613 = ($w*7 + $i) % 613 AND id < 400000;
        UPDATE t   SET id = id + 9000000 WHERE id = $w*50000 + $i;
        UPDATE ref SET id = id + 9000000 WHERE id = $w*50000 + $i;
        DELETE FROM t   WHERE id % 1499 = ($w*11 + $i) % 1499 AND id < 400000;
        DELETE FROM ref WHERE id % 1499 = ($w*11 + $i) % 1499 AND id < 400000;
        COMMIT;" ; done ) &
done
sleep 1
$P -c "CALL elliva_tde_encrypt_table_online('t', batch_blocks => 200, lock_wait => '500ms')" 2>&1 | grep NOTICE
wait
$P -At <<'SQL'
SELECT 'access method', amname FROM pg_class c JOIN pg_am a ON a.oid = c.relam WHERE relname = 't';
SELECT 'rows t / ref', (SELECT count(*) FROM t), (SELECT count(*) FROM ref);
SELECT 'only in t',   count(*) FROM (SELECT * FROM t EXCEPT ALL SELECT * FROM ref) x;
SELECT 'only in ref', count(*) FROM (SELECT * FROM ref EXCEPT ALL SELECT * FROM t) x;
SET enable_seqscan = off; SET enable_bitmapscan = off;
SELECT 'index a matches', count(*) = (SELECT count(*) FROM ref WHERE a >= 0) FROM t WHERE a >= 0;
SELECT 'pk lookups ok', bool_and(EXISTS (SELECT 1 FROM t WHERE t.id = r.id)) FROM (SELECT id FROM ref ORDER BY random() LIMIT 2000) r;
SQL
