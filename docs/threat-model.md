# elliva_tde threat model

## What elliva_tde protects

| Threat | Protected? | How |
| --- | --- | --- |
| Stolen or copied disk, data files, or file-system snapshot | yes | table rows and index keys (elliva_heap) or values (enc_* columns) are AES-256 encrypted in data files |
| WAL files, archived WAL, streaming replicas | yes | the same ciphertext is written to WAL |
| Physical backups (`pg_basebackup`, file copies) | yes | data stays ciphertext; `elliva-backup.sh` encrypts the whole backup again |
| Logical backups (`pg_dump`) | yes with `elliva-backup.sh` | the dump stream is encrypted with a per-backup key |
| An operating-system user who can read files of the running server but not log in to PostgreSQL | yes | keys live only in server memory; on disk only wrapped keys |
| Changed or swapped encrypted data or backup files | detected | AES-GCM authentication for values, rows and backup chunks |
| A database user without the decrypt privilege (enc_* columns) | yes | values cannot be read in plain text through SQL |
| Key administrators misusing their access | audited | hash-chained audit log; separation of duties; security-officer and backup-operator roles |

## What elliva_tde does not protect

| Not protected | Why | Mitigation |
| --- | --- | --- |
| PostgreSQL superusers and anyone who can run SQL as the table owner | they read data through SQL like any application | least privilege, separation of duties, auditing (pgaudit) |
| Applications and their users | data is decrypted for authorised queries | application security |
| System catalogs (table and column names), temporary files, server logs | written by PostgreSQL itself | LUKS disk encryption (`docs/luks-runbook.md`); `log_statement = 'ddl'` |
| A root user on the running server | can read server memory | host hardening; HSM or cloud KMS so keys can be revoked |
| Loss of the key provider's keys | data and backups become unreadable by design | back up keys separately (file, Vault snapshot, HSM backup, KMS deletion protection) |

## Cryptography

AES-256-GCM for values, rows, wrapped keys and backup chunks; AES-256-XTS self-tested for pages;
random keys from OpenSSL `RAND_bytes`; a crypto self-test runs at server start and stops the server
if it fails. elliva_tde has not been FIPS 140-3 validated.
