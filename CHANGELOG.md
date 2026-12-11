# Changelog

## 0.8.2 (preview)

- Fix: tables without a TOAST table (only short columns, e.g. int + varchar(20)) failed to convert
  with "AccessExclusiveLock required to add toast table"
- Fix: elliva-encrypt-instance.sh failed in databases whose search_path does not include public;
  a failure in one database no longer stops the run

- AWS KMS and Azure Key Vault key providers (key stays in the cloud; only a wrapped copy in PGDATA),
  and AWS Secrets Manager / Azure Key Vault secret providers
- Encrypted logical and physical backups (`elliva-backup.sh`, `elliva_crypt`): a random AES-256 key
  per backup, wrapped by a provider key; authenticated 1 MiB chunks; verify and restore
- Key inventory view `elliva_tde_key_inventory` and backup list `elliva_tde_backups`
- Role `elliva_tde_backup_operator`; setting `elliva_tde.restore_mode` for logical restores
- Advanced benchmark with latency percentiles, CPU split, WAL and backup timings, HTML report
- Compliance report knows cloud providers and backups
- Test suites: cloud and backup tests, `elliva_crypt` edge cases, release tests

## 0.8.1

- Benchmark tool; memory-use fix for large inserts into encrypted indexes

## 0.8

- HSM key provider (PKCS#11), hash-chained audit log of key operations, security-officer role,
  separation of duties, compliance report

## 0.7

- Online conversion of existing tables to encrypted tables

## 0.6 and earlier

- Encrypted table access method (`elliva_heap`) and encrypted B-tree indexes, instance-wide
  encryption, encrypted column types (`enc_*`), key providers (file, command/Vault), principal-key
  and data-key rotation
