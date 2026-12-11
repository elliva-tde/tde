\set VERBOSITY terse
CREATE TABLE patients (id int GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
                        name text NOT NULL, ssn enc_text, salary enc_numeric, code enc_varchar(10),
                        joined enc_date, active enc_bool, created timestamptz DEFAULT now());
INSERT INTO patients (name, ssn, salary, code, joined, active)
  VALUES ('Asha', '111-22-3333', 5000.50, 'A-1', '2020-01-15', true);
-- view keeps the table name, table becomes patients_encrypted
SELECT elliva_tde_create_compat_view('patients', swap => true);
SELECT attname, format_type(atttypid, atttypmod) FROM pg_attribute
 WHERE attrelid = 'patients'::regclass AND attnum > 0 ORDER BY attnum;
SELECT id, name, ssn, salary, code, joined, active FROM patients;
-- writes through the view use the original types
INSERT INTO patients (name, ssn, salary, joined, active) VALUES ('Ravi', '444-55-6666', 7200, '2021-06-01', false);
UPDATE patients SET salary = salary + 100, active = true WHERE name = 'Ravi';
SELECT id, name, ssn, salary, code, joined, active FROM patients ORDER BY id;
SELECT pg_typeof(salary), pg_typeof(joined), pg_typeof(code) FROM patients LIMIT 1;
INSERT INTO patients (name, code) VALUES ('Long', 'way-too-long-code');
SELECT sum(salary) FROM patients;
DELETE FROM patients WHERE name = 'Asha';
SELECT count(*) FROM patients_encrypted;
SELECT pg_typeof(ssn) FROM patients_encrypted;
SELECT created IS NOT NULL AS has_default FROM patients;
-- non-swap form, table without primary key
CREATE TABLE notes (body enc_text);
INSERT INTO notes VALUES ('hello');
SELECT elliva_tde_create_compat_view('notes');
SELECT body, pg_typeof(body) FROM notes_plain;
INSERT INTO notes_plain VALUES ('world');
SELECT count(*) FROM notes;
UPDATE notes_plain SET body = 'x';
-- the view runs with the caller's rights: no decrypt privilege, no plaintext
CREATE ROLE cv_user;
GRANT SELECT ON patients, patients_encrypted TO cv_user;
SET ROLE cv_user;
SELECT ssn FROM patients;
RESET ROLE;
DROP VIEW patients; DROP TABLE patients_encrypted; DROP VIEW notes_plain; DROP TABLE notes;
DROP ROLE cv_user;
