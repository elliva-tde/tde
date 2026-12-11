\set VERBOSITY terse
-- data-key generations: generation 0 exists after the first encrypted value
SELECT generation, is_current FROM elliva_tde_data_keys() ORDER BY 1;
CREATE TABLE dk (id int PRIMARY KEY, ssn enc_text, amount enc_numeric, born enc_date);
CREATE INDEX dk_ssn_hash ON dk USING hash (ssn);
INSERT INTO dk SELECT g, 'ssn-' || g, g * 10.5, date '2000-01-01' + g FROM generate_series(1, 20) g;
SELECT elliva_tde_key_generation(ssn) AS gen, count(*) FROM dk GROUP BY 1;
-- rotate: new values use generation 1, old ones stay readable
SELECT elliva_tde_rotate_data_key();
SELECT generation, is_current FROM elliva_tde_data_keys() ORDER BY 1;
INSERT INTO dk VALUES (21, 'ssn-21', 220.5, date '2000-01-22');
SELECT elliva_tde_key_generation(ssn) AS gen, count(*) FROM dk GROUP BY 1 ORDER BY 1;
SELECT id, ssn, amount, born FROM dk WHERE id IN (1, 21) ORDER BY id;
-- equality and the hash index work across generations (HMAC key is generation 0)
SET enable_seqscan = off;
SELECT id FROM dk WHERE ssn = 'ssn-7'::enc_text;
SELECT id FROM dk WHERE ssn = 'ssn-21'::enc_text;
RESET enable_seqscan;
SELECT count(*) FROM dk WHERE amount > 100::numeric::enc_numeric;
-- generation 0 cannot be deleted; the current generation cannot be retired
SELECT elliva_tde_retire_data_key(0);
SELECT elliva_tde_retire_data_key(1);
-- old generation still in use
SELECT elliva_tde_rotate_data_key();
SELECT elliva_tde_retire_data_key(1);
-- re-encrypt the database, then retire generation 1
SELECT rel, rows_rewritten FROM elliva_tde_reencrypt_database() WHERE rel = 'dk'::regclass;
SELECT elliva_tde_key_generation(ssn) AS gen, count(*) FROM dk GROUP BY 1 ORDER BY 1;
SELECT elliva_tde_retire_data_key(1);
SELECT generation, is_current FROM elliva_tde_data_keys() ORDER BY 1;
-- a new session sees the same generations and still reads everything
\c
SELECT generation, is_current FROM elliva_tde_data_keys() ORDER BY 1;
SELECT id, ssn, amount FROM dk WHERE ssn = 'ssn-21'::enc_text;
SELECT count(*), sum(amount::numeric) FROM dk;
-- non-superusers cannot rotate
CREATE ROLE dk_user;
SET ROLE dk_user;
SELECT elliva_tde_rotate_data_key();
RESET ROLE;
DROP ROLE dk_user;
-- key cache
SELECT enabled, entries > 0 AS has_entries FROM elliva_tde_key_cache_info();
SELECT provider_calls AS calls_before FROM elliva_tde_key_cache_info() \gset
\c
SELECT count(*) FROM dk;
SELECT ssn FROM dk WHERE id = 3;
SELECT provider_calls = :calls_before AS no_new_provider_call FROM elliva_tde_key_cache_info();
SELECT elliva_tde_key_cache_reset();
SELECT entries FROM elliva_tde_key_cache_info();
\c
SELECT ssn FROM dk WHERE id = 4;
SELECT provider_calls = :calls_before + 1 AS one_provider_call FROM elliva_tde_key_cache_info();
