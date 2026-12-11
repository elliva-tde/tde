/* elliva_tde--0.1.sql */
-- Copyright (c) 2026, Elliva Software Consulting

\echo Use "CREATE EXTENSION elliva_tde" to load this file. \quit

-- ----------------------------------------------------------------------
-- Information
-- ----------------------------------------------------------------------

CREATE FUNCTION elliva_tde_version()
RETURNS text
LANGUAGE C IMMUTABLE STRICT
AS 'MODULE_PATHNAME';

CREATE FUNCTION elliva_tde_server_info(
    OUT extension_version text,
    OUT storage_hooks boolean,
    OUT server_api_version integer)
RETURNS record
LANGUAGE C STABLE STRICT
AS 'MODULE_PATHNAME';

CREATE FUNCTION elliva_tde_selftest(OUT test text, OUT passed boolean)
RETURNS SETOF record
LANGUAGE C VOLATILE STRICT
AS 'MODULE_PATHNAME';

-- ----------------------------------------------------------------------
-- Key providers (global: shared by all databases of the instance)
-- ----------------------------------------------------------------------

CREATE FUNCTION elliva_tde_add_global_key_provider_file(provider_name text, file_path text)
RETURNS void
LANGUAGE C VOLATILE STRICT
AS 'MODULE_PATHNAME';

CREATE FUNCTION elliva_tde_delete_global_key_provider(provider_name text)
RETURNS void
LANGUAGE C VOLATILE STRICT
AS 'MODULE_PATHNAME';

CREATE FUNCTION elliva_tde_list_global_key_providers(
    OUT provider_name text,
    OUT provider_type text,
    OUT options text)
RETURNS SETOF record
LANGUAGE C STABLE STRICT
AS 'MODULE_PATHNAME';

CREATE FUNCTION elliva_tde_create_key(key_name text, provider_name text)
RETURNS void
LANGUAGE C VOLATILE STRICT
AS 'MODULE_PATHNAME';

-- ----------------------------------------------------------------------
-- Principal key of the current database
-- ----------------------------------------------------------------------

CREATE FUNCTION elliva_tde_set_principal_key(key_name text, provider_name text)
RETURNS void
LANGUAGE C VOLATILE STRICT
AS 'MODULE_PATHNAME';

CREATE FUNCTION elliva_tde_principal_key_info(
    OUT provider_name text,
    OUT key_name text,
    OUT fingerprint text,
    OUT set_at text,
    OUT rotation_pending boolean)
RETURNS SETOF record
LANGUAGE C STABLE STRICT
AS 'MODULE_PATHNAME';

CREATE FUNCTION elliva_tde_verify_principal_key()
RETURNS boolean
LANGUAGE C VOLATILE STRICT
AS 'MODULE_PATHNAME';

-- ----------------------------------------------------------------------
-- Relation keys. In 0.1 these are called by hand; from 0.2 the storage
-- hook creates and removes relation keys automatically.
-- ----------------------------------------------------------------------

CREATE FUNCTION elliva_tde_create_relation_key(rel regclass)
RETURNS void
LANGUAGE C VOLATILE STRICT
AS 'MODULE_PATHNAME';

CREATE FUNCTION elliva_tde_delete_relation_key(rel regclass)
RETURNS boolean
LANGUAGE C VOLATILE STRICT
AS 'MODULE_PATHNAME';

CREATE FUNCTION elliva_tde_relation_keys(OUT tablespace_oid oid, OUT relfilenode oid)
RETURNS SETOF record
LANGUAGE C STABLE STRICT
AS 'MODULE_PATHNAME';

CREATE FUNCTION elliva_tde_test_page_encryption(rel regclass)
RETURNS boolean
LANGUAGE C VOLATILE STRICT
AS 'MODULE_PATHNAME';

-- ----------------------------------------------------------------------
-- Privileges: key management is for superusers only.
-- ----------------------------------------------------------------------

REVOKE ALL ON FUNCTION elliva_tde_add_global_key_provider_file(text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION elliva_tde_delete_global_key_provider(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION elliva_tde_list_global_key_providers() FROM PUBLIC;
REVOKE ALL ON FUNCTION elliva_tde_create_key(text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION elliva_tde_set_principal_key(text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION elliva_tde_principal_key_info() FROM PUBLIC;
REVOKE ALL ON FUNCTION elliva_tde_verify_principal_key() FROM PUBLIC;
REVOKE ALL ON FUNCTION elliva_tde_create_relation_key(regclass) FROM PUBLIC;
REVOKE ALL ON FUNCTION elliva_tde_delete_relation_key(regclass) FROM PUBLIC;
REVOKE ALL ON FUNCTION elliva_tde_relation_keys() FROM PUBLIC;
REVOKE ALL ON FUNCTION elliva_tde_test_page_encryption(regclass) FROM PUBLIC;
