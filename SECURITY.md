# Security policy

elliva_tde protects sensitive data, so we treat security reports as our highest priority.

## Reporting a vulnerability

Please **do not open a public issue** for a security problem. Report it privately to
Elliva Software Consulting through the contact page at https://ellivainc.com, with:

- the elliva_tde version (`SELECT elliva_tde_version();`) and PostgreSQL version
- what an attacker can do, and the steps to reproduce it
- whether the problem is already public

We acknowledge reports within 3 working days, agree a fix date with you, and credit
you in the release notes unless you prefer otherwise.

## Supported versions

| Version | Security fixes |
| --- | --- |
| 0.8.x | yes |
| earlier | no: upgrade with `ALTER EXTENSION elliva_tde UPDATE` |

## Scope

See `docs/threat-model.md` for what elliva_tde does and does not protect against.
