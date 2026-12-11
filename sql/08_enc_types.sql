\set VERBOSITY terse
-- uses the principal key set in 04/06 (db-key-3 from second-file)
CREATE TABLE emp (
  id      int PRIMARY KEY,
  name    enc_varchar(20),
  note    enc_text,
  salary  enc_numeric,
  age     enc_int4,
  acct    enc_int8,
  dob     enc_date,
  joined  enc_timestamp
);
INSERT INTO emp VALUES
  (1, 'manu',  'likes tea',   85000,    31, 9000000001, '1994-04-12', '2020-01-15 09:30:00'),
  (2, 'asha',  'likes coffee', 92000.50, 28, 9000000002, '1997-11-02', '2021-06-01 10:00:00'),
  (3, 'ravi',  NULL,           70000,    45, 9000000003, '1980-02-29', '2018-03-20 18:45:10'),
  (4, 'meera', '',             '00085000.00', 39, 9000000004, '1986-07-07', '2019-12-31 23:59:59');
SELECT * FROM emp ORDER BY id;

-- the data key was created on first use
SELECT elliva_tde_data_key_exists();

-- stored values are ciphertext: plaintext not visible, same value encrypts differently
SELECT position('manu' IN encode(name::bytea, 'escape')) AS plaintext_found FROM emp WHERE id = 1;
SELECT length(name::bytea) AS stored_bytes FROM emp WHERE id = 1;
SELECT 'x'::enc_text::bytea = 'x'::enc_text::bytea AS same_ciphertext;

-- comparisons and filters
SELECT id FROM emp WHERE name = 'asha';
SELECT id FROM emp WHERE salary = 85000 ORDER BY id;           -- 85000 and 00085000.00 are equal
SELECT id FROM emp WHERE salary > '80000' ORDER BY salary;
SELECT id FROM emp WHERE dob < '1990-01-01' ORDER BY dob;
SELECT id FROM emp WHERE joined >= '2020-01-01' ORDER BY joined;
SELECT id FROM emp WHERE age BETWEEN '30' AND '40' ORDER BY id;
SELECT id FROM emp WHERE acct = 9000000003;
SELECT id FROM emp WHERE note IS NULL;
SELECT id FROM emp WHERE note = '';
SELECT id FROM emp ORDER BY name;

-- expressions work through the base type
SELECT name || '!' AS n, upper(name) AS u, salary * 2 AS s2, age + 1 AS a1,
       dob + 1 AS d1, joined + interval '1 day' AS j1
  FROM emp WHERE id = 1;
SELECT count(*) FROM emp WHERE name LIKE 'm%';
SELECT sum(salary), avg(age)::numeric(5,2), min(dob), max(joined) FROM emp;

-- indexes: B-tree and hash, including unique
CREATE UNIQUE INDEX emp_name_idx ON emp (name);
CREATE INDEX emp_salary_hash ON emp USING hash (salary);
CREATE INDEX emp_dob_idx ON emp (dob);
SET enable_seqscan = off;
EXPLAIN (COSTS OFF) SELECT id FROM emp WHERE name = 'ravi';
SELECT id FROM emp WHERE name = 'ravi';
EXPLAIN (COSTS OFF) SELECT id FROM emp WHERE salary = '70000';
SELECT id FROM emp WHERE salary = '70000';
SELECT id FROM emp WHERE dob > '1990-01-01' ORDER BY dob;
RESET enable_seqscan;
INSERT INTO emp (id, name) VALUES (5, 'manu');                   -- duplicate in unique index

-- hash join and merge join agree (numeric 85000 = 85000.00)
CREATE TABLE bonus (salary enc_numeric, amount int);
INSERT INTO bonus VALUES ('85000.00', 500), (92000.5, 700);
SET enable_mergejoin = off; SET enable_nestloop = off;
SELECT e.id, b.amount FROM emp e JOIN bonus b ON e.salary = b.salary ORDER BY e.id;
RESET enable_mergejoin; SET enable_hashjoin = off;
SELECT e.id, b.amount FROM emp e JOIN bonus b ON e.salary = b.salary ORDER BY e.id;
RESET enable_hashjoin; RESET enable_nestloop;

-- update, delete
UPDATE emp SET salary = salary + 1000, note = 'promoted' WHERE id = 3;
SELECT salary, note FROM emp WHERE id = 3;
DELETE FROM emp WHERE id = 4;
SELECT count(*) FROM emp;

-- length limit and invalid input
INSERT INTO emp (id, name) VALUES (6, 'this name is far too long');
SELECT 'this name is far too long'::enc_varchar(8);
SELECT 'abc'::enc_int4;
SELECT '2026-02-30'::enc_date;
SELECT '99999999999'::enc_int4;

-- dates do not depend on DateStyle
SET datestyle = 'SQL, DMY';
SELECT dob, joined FROM emp WHERE id = 1;
INSERT INTO emp (id, dob) VALUES (7, '05/06/2001');
RESET datestyle;
SELECT dob FROM emp WHERE id = 7;

-- convert an existing plain column
CREATE TABLE cust (id int, pan varchar(19));
INSERT INTO cust VALUES (1, '4111-1111-1111-1111'), (2, '5500-0000-0000-0004');
ALTER TABLE cust ALTER COLUMN pan TYPE enc_varchar(19) USING pan::enc_varchar(19);
SELECT * FROM cust ORDER BY id;
SELECT id FROM cust WHERE pan = '5500-0000-0000-0004';

-- COPY round trip
COPY (SELECT id, name, salary FROM emp ORDER BY id) TO STDOUT;
CREATE TABLE emp_copy (id int, name enc_varchar(20), salary enc_numeric);
COPY emp_copy FROM STDIN;
10	zara	55000
11	\N	1.5
\.
SELECT * FROM emp_copy ORDER BY id;

-- tampering and type confusion are detected
SELECT overlay(note::bytea PLACING '\x00'::bytea FROM 20 FOR 1)::enc_text FROM emp WHERE id = 1;
SELECT (name::bytea)::enc_text FROM emp WHERE id = 1;
SELECT '\x0102'::bytea::enc_text;
