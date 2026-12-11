\set VERBOSITY terse
CREATE ROLE clerk LOGIN;
CREATE ROLE analyst LOGIN;
GRANT SELECT, INSERT ON emp TO clerk, analyst;
GRANT EXECUTE ON FUNCTION elliva_tde_decrypt_privilege() TO analyst;

SET ROLE clerk;
-- may write and filter, but not read plain values
INSERT INTO emp (id, name, salary) VALUES (20, 'kiran', 61000);
SELECT count(*) FROM emp WHERE name = 'kiran';
SELECT id FROM emp WHERE salary = '61000';
SELECT name FROM emp WHERE id = 20;
SELECT salary::numeric FROM emp WHERE id = 20;
SELECT name || '' FROM emp WHERE id = 20;
-- ciphertext is visible, plaintext is not
SELECT position('kiran' IN encode(name::bytea, 'escape')) FROM emp WHERE id = 20;
RESET ROLE;

SET ROLE analyst;
SELECT name, salary FROM emp WHERE id = 20;
RESET ROLE;

REVOKE EXECUTE ON FUNCTION elliva_tde_decrypt_privilege() FROM analyst;
SET ROLE analyst;
SELECT name FROM emp WHERE id = 20;
RESET ROLE;

DROP OWNED BY clerk, analyst;
DROP ROLE clerk, analyst;
