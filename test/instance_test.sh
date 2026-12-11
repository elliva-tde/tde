#!/bin/bash
# End-to-end: an existing instance switched to "encrypt every table" (0.6). Usage: test/instance_test.sh [bindir]
set -u
B=${1:-$(pg_config --bindir)}; P="$B/psql -h /tmp/ei -p 55498 -XAtq"
rm -rf /tmp/ei; mkdir -p /tmp/ei; $B/initdb -D /tmp/ei/d -A trust >/dev/null
# existing data BEFORE elliva_tde: a plain app database
$B/pg_ctl -D /tmp/ei/d -l /tmp/ei/log -o "-p 55498 -k /tmp/ei -c listen_addresses=''" -w start >/dev/null
$P -d postgres -c "CREATE DATABASE appdb"
$P -d appdb -c "CREATE TABLE orders (id int PRIMARY KEY, customer text, amount numeric); CREATE INDEX ON orders(customer);
 INSERT INTO orders SELECT g, 'ZQ-cust-'||g, g FROM generate_series(1,1000) g;
 CREATE TABLE docs (id int PRIMARY KEY, body text); CREATE INDEX docs_fts ON docs USING gin (to_tsvector('simple', body));"
$B/pg_ctl -D /tmp/ei/d -w stop >/dev/null
# ---- enable instance-wide encryption
cat >> /tmp/ei/d/postgresql.conf <<C
shared_preload_libraries = 'elliva_tde'
elliva_tde.encrypt_all_tables = on
elliva_tde.default_key_provider = 'instance-keys'
elliva_tde.default_key_name = 'pg-%d'
C
$B/pg_ctl -D /tmp/ei/d -l /tmp/ei/log -o "-p 55498 -k /tmp/ei -c listen_addresses=''" -w start >/dev/null
PATH=$B:$PATH bash "$(dirname "$0")/../tools/elliva-encrypt-instance.sh" -h /tmp/ei -p 55498 --provider-file instance-keys /tmp/ei/keys
echo "== new database inherits everything"
$P -d postgres -c "CREATE DATABASE newdb"
$P -d newdb -c "CREATE TABLE t (id int PRIMARY KEY, s text); INSERT INTO t VALUES (1, 'ZQ-newdb'); SELECT a.amname FROM pg_class c JOIN pg_am a ON a.oid=c.relam WHERE relname='t'; SELECT key_name FROM elliva_tde_principal_key_info();"
echo "== plain table refused"
$P -d newdb -c "CREATE TABLE p (id int) USING heap" 2>&1
$P -d newdb -c "CREATE TABLE ctas AS SELECT 1 AS x; CREATE MATERIALIZED VIEW mv AS SELECT 1 AS x; SELECT relname, amname FROM pg_class c JOIN pg_am a ON a.oid=c.relam WHERE relname IN ('ctas','mv') ORDER BY 1"
$P -d newdb -c "CREATE TABLE parted (id int, k int) PARTITION BY RANGE (k); CREATE TABLE parted_1 PARTITION OF parted FOR VALUES FROM (0) TO (100); SELECT amname FROM pg_class c JOIN pg_am a ON a.oid=c.relam WHERE relname='parted_1'"
$P -d newdb -c "ALTER TABLE t SET ACCESS METHOD heap" 2>&1
$P -d newdb -c "CREATE TEMP TABLE tmp1 (x int); SELECT amname FROM pg_class c JOIN pg_am a ON a.oid=c.relam WHERE relname='tmp1'"
echo "== appdb after conversion"
$P -d appdb -c "SELECT * FROM elliva_tde_unencrypted_tables(); SET enable_seqscan=off; SELECT id FROM orders WHERE customer='ZQ-cust-77'"
$P -d appdb -c "CHECKPOINT"
F=/tmp/ei/d/$($P -d appdb -c "SELECT pg_relation_filepath('orders')"); echo "orders file plaintext hits: $(grep -ac ZQ-cust $F)"
ls /tmp/ei/keys* 2>/dev/null; cat /tmp/ei/log | grep "principal key" | head
$B/pg_ctl -D /tmp/ei/d -w stop >/dev/null
