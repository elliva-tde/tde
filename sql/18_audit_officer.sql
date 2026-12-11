\set VERBOSITY terse
-- 0.8: audit log, security officer, HSM provider options, compliance report

-- earlier tests changed keys: the audit log has records and its chain is intact
SELECT records > 0 AS has_records, valid, problem FROM elliva_tde_audit_verify();
SELECT count(*) > 0 AS has_failed_records FROM elliva_tde_audit_log() WHERE result = 'failed';

-- a successful key operation is recorded with who did it
SELECT elliva_tde_add_global_key_provider_file('audit-file', '/tmp/elliva_tde_regress/audit-keys');
SELECT elliva_tde_create_key('audit-k1', 'audit-file');
SELECT operation, target, result, session_user_name = current_user AS by_me
  FROM elliva_tde_audit_log() ORDER BY seq DESC LIMIT 1;

-- a failed one too, with the error message
SELECT elliva_tde_create_key('audit-k1', 'audit-file');
SELECT operation, target, result, detail
  FROM elliva_tde_audit_log() ORDER BY seq DESC LIMIT 1;

-- sequence numbers have no gaps, hashes chain
SELECT bool_and(seq = rn) AS gapless
  FROM (SELECT seq, row_number() OVER (ORDER BY seq) AS rn FROM elliva_tde_audit_log()) x;
SELECT valid FROM elliva_tde_audit_verify();

-- security officer: may manage keys, may not read data
CREATE ROLE elliva_custodian LOGIN;
GRANT elliva_tde_security_officer TO elliva_custodian;
SET ROLE elliva_custodian;
SELECT allowed, separation_of_duties, reason FROM elliva_tde_key_admin_check();
SELECT elliva_tde_create_key('audit-k2', 'audit-file');
SELECT key_name IS NOT NULL AS sees_key FROM elliva_tde_principal_key_info();
SELECT count(*) FROM cards;
RESET ROLE;
SELECT operation, target, result, session_user_name = session_user AS session_is_me, current_user_name
  FROM elliva_tde_audit_log() ORDER BY seq DESC LIMIT 1;

-- anyone else: no
CREATE ROLE elliva_clerk LOGIN;
SET ROLE elliva_clerk;
SELECT allowed, reason FROM elliva_tde_key_admin_check();
SELECT elliva_tde_create_key('audit-k3', 'audit-file');
SELECT * FROM elliva_tde_audit_log();
RESET ROLE;

-- HSM provider: options are checked before anything is stored
SELECT elliva_tde_add_global_key_provider_pkcs11('hsm', 'relative.so', 'TOKEN', 'wrap', '/tmp/pin');
SELECT elliva_tde_add_global_key_provider_pkcs11('hsm', '/usr/lib/x.so', 'TO;KEN', 'wrap', '/tmp/pin');
SELECT elliva_tde_add_global_key_provider_pkcs11('hsm', '/nonexistent/hsm.so', 'TOKEN', 'wrap', '/tmp/pin');
SELECT elliva_tde_create_key('k', 'hsm');
SELECT provider_type, options FROM elliva_tde_list_global_key_providers() WHERE provider_name = 'hsm';
SELECT elliva_tde_delete_global_key_provider('hsm');

-- compliance report
SELECT area, item, status FROM elliva_tde_compliance_report()
 WHERE item IN ('principal key', 'principal key rotation', 'principal key reachable',
                'separation of duties', 'audit log', 'audit log integrity', 'security officers')
 ORDER BY area, item;
SELECT count(*) > 15 AS full_report FROM elliva_tde_compliance_report();

REVOKE elliva_tde_security_officer FROM elliva_custodian;
DROP ROLE elliva_custodian;
DROP ROLE elliva_clerk;
SELECT elliva_tde_delete_global_key_provider('audit-file');
