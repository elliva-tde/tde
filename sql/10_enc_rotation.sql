\set VERBOSITY terse
SELECT name, salary FROM emp WHERE id = 1;
-- rotate the principal key: the data key is re-wrapped, values stay readable
SELECT elliva_tde_create_key('db-key-4', 'second-file');
SELECT elliva_tde_set_principal_key('db-key-4', 'second-file');
SELECT key_name, rotation_pending FROM elliva_tde_principal_key_info();
SELECT name, salary FROM emp WHERE id = 1;
-- a new session loads the data key from the key map again
\c
SELECT name, salary, dob FROM emp WHERE id = 1;
SELECT count(*) FROM elliva_tde_relation_keys();     -- data key is not listed as a relation key
-- another database has its own data key: ciphertext from here does not decrypt there
SELECT note::bytea AS ct FROM emp WHERE id = 1 \gset
SELECT current_database() AS origdb \gset
CREATE DATABASE elliva_other2;
\c elliva_other2
CREATE EXTENSION elliva_tde;
SELECT elliva_tde_set_principal_key('db-key-4', 'second-file');
SELECT :'ct'::bytea::enc_text;
\c :origdb
DROP DATABASE elliva_other2;
