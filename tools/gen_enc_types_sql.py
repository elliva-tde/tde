#!/usr/bin/env python3
"""Generate the SQL for elliva_tde's encrypted column types.

Writes the install scripts for 0.2 and 0.3 and the upgrade scripts
0.1->0.2 and 0.2->0.3. Run from the project root.
"""

TYPES_02 = [
    # name, base type, extra source types for assignment casts
    ("enc_text", "text", ["varchar"]),
    ("enc_varchar", "varchar", ["text"]),
    ("enc_numeric", "numeric", ["int4", "int8"]),
    ("enc_int4", "int4", []),
    ("enc_int8", "int8", ["int4"]),
    ("enc_date", "date", []),
    ("enc_timestamp", "timestamp", ["date"]),
]

TYPES_03 = [
    ("enc_bytea", "bytea", []),
    ("enc_jsonb", "jsonb", ["text", "json"]),
    ("enc_float8", "float8", ["float4", "int4", "int8", "numeric"]),
    ("enc_bool", "bool", []),
    ("enc_uuid", "uuid", ["text"]),
    ("enc_timestamptz", "timestamptz", ["timestamp", "date"]),
]

# type category, so operators like ||, +, LIKE resolve the way they do for the base type
CATEGORY = {"text": "S", "varchar": "S", "numeric": "N", "int4": "N", "int8": "N",
            "date": "D", "timestamp": "D",
            "bytea": "U", "jsonb": "U", "float8": "N", "bool": "B", "uuid": "U", "timestamptz": "D"}

OPS = [  # operator, suffix, commutator, negator, restrict, join
    ("=", "eq", "=", "<>", "eqsel", "eqjoinsel"),
    ("<>", "ne", "<>", "=", "neqsel", "neqjoinsel"),
    ("<", "lt", ">", ">=", "scalarltsel", "scalarltjoinsel"),
    ("<=", "le", ">=", ">", "scalarlesel", "scalarlejoinsel"),
    (">", "gt", "<", "<=", "scalargtsel", "scalargtjoinsel"),
    (">=", "ge", "<=", "<", "scalargesel", "scalargejoinsel"),
]


def type_sql(t, base, sources):
    out = []
    a = out.append
    a(f"-- ---------------------------------------------------------------- {t}")
    a(f"CREATE TYPE {t};")
    a(f"CREATE FUNCTION {t}_in(cstring, oid, integer) RETURNS {t}\n"
      f"  AS 'MODULE_PATHNAME', '{t}_in' LANGUAGE C STABLE STRICT PARALLEL SAFE;")
    a(f"CREATE FUNCTION {t}_out({t}) RETURNS cstring\n"
      f"  AS 'MODULE_PATHNAME', '{t}_out' LANGUAGE C STABLE STRICT PARALLEL SAFE;")
    typmod = ""
    if t == "enc_varchar":
        a("CREATE FUNCTION enc_varchar_typmod_in(cstring[]) RETURNS integer\n"
          "  AS 'MODULE_PATHNAME', 'enc_varchar_typmod_in' LANGUAGE C IMMUTABLE STRICT PARALLEL SAFE;")
        a("CREATE FUNCTION enc_varchar_typmod_out(integer) RETURNS cstring\n"
          "  AS 'MODULE_PATHNAME', 'enc_varchar_typmod_out' LANGUAGE C IMMUTABLE STRICT PARALLEL SAFE;")
        typmod = ",\n  TYPMOD_IN = enc_varchar_typmod_in, TYPMOD_OUT = enc_varchar_typmod_out"
    a(f"CREATE TYPE {t} (\n  INPUT = {t}_in, OUTPUT = {t}_out,\n"
      f"  INTERNALLENGTH = VARIABLE, STORAGE = extended, ALIGNMENT = int4,\n"
      f"  CATEGORY = '{CATEGORY[base]}'{typmod}\n);")
    a(f"COMMENT ON TYPE {t} IS 'encrypted {base} (elliva_tde)';")

    # casts to the base type (decrypt) and from base/source types (encrypt)
    a(f"CREATE FUNCTION {t}_to_{base}({t}) RETURNS {base}\n"
      f"  AS 'MODULE_PATHNAME', '{t}_to_base' LANGUAGE C STABLE STRICT PARALLEL SAFE;")
    if t == "enc_varchar":
        a(f"CREATE CAST ({t} AS text) WITH FUNCTION {t}_to_{base}({t}) AS IMPLICIT;")
        a(f"CREATE CAST ({t} AS varchar) WITH FUNCTION {t}_to_{base}({t}) AS ASSIGNMENT;")
    else:
        a(f"CREATE CAST ({t} AS {base}) WITH FUNCTION {t}_to_{base}({t}) AS IMPLICIT;")
    for src in [base] + sources:
        a(f"CREATE FUNCTION {t}_from_{src}({src}) RETURNS {t}\n"
          f"  AS 'MODULE_PATHNAME', '{t}_from_base' LANGUAGE C STABLE STRICT PARALLEL SAFE;")
        a(f"CREATE CAST ({src} AS {t}) WITH FUNCTION {t}_from_{src}({src}) AS ASSIGNMENT;")
    if base != "bytea":   # enc_bytea <-> bytea casts are the decrypt/encrypt casts
        a(f"CREATE CAST ({t} AS bytea) WITHOUT FUNCTION;   -- explicit: shows the stored ciphertext")
        a(f"CREATE CAST (bytea AS {t}) WITHOUT FUNCTION;   -- explicit: load stored ciphertext (checked on decrypt)")
    if t == "enc_varchar":
        a("CREATE FUNCTION enc_varchar(enc_varchar, integer, boolean) RETURNS enc_varchar\n"
          "  AS 'MODULE_PATHNAME', 'enc_varchar_length' LANGUAGE C STABLE STRICT PARALLEL SAFE;")
        a("CREATE CAST (enc_varchar AS enc_varchar) WITH FUNCTION enc_varchar(enc_varchar, integer, boolean) AS IMPLICIT;")

    # comparison functions and operators
    a(f"CREATE FUNCTION {t}_cmp({t}, {t}) RETURNS integer\n"
      f"  AS 'MODULE_PATHNAME', '{t}_cmp' LANGUAGE C IMMUTABLE STRICT PARALLEL SAFE;")
    a(f"CREATE FUNCTION {t}_hash({t}) RETURNS integer\n"
      f"  AS 'MODULE_PATHNAME', '{t}_hash' LANGUAGE C IMMUTABLE STRICT PARALLEL SAFE;")
    for op, sfx, com, neg, rest, join in OPS:
        a(f"CREATE FUNCTION {t}_{sfx}({t}, {t}) RETURNS boolean\n"
          f"  AS 'MODULE_PATHNAME', '{t}_{sfx}' LANGUAGE C IMMUTABLE STRICT PARALLEL SAFE;")
    for op, sfx, com, neg, rest, join in OPS:
        extra = ", HASHES, MERGES" if op == "=" else ""
        a(f"CREATE OPERATOR {op} (LEFTARG = {t}, RIGHTARG = {t}, PROCEDURE = {t}_{sfx},\n"
          f"  COMMUTATOR = {com}, NEGATOR = {neg}, RESTRICT = {rest}, JOIN = {join}{extra});")
    a(f"CREATE OPERATOR CLASS {t}_btree_ops DEFAULT FOR TYPE {t} USING btree AS\n"
      f"  OPERATOR 1 <, OPERATOR 2 <=, OPERATOR 3 =, OPERATOR 4 >=, OPERATOR 5 >,\n"
      f"  FUNCTION 1 {t}_cmp({t}, {t});")
    a(f"CREATE OPERATOR CLASS {t}_hash_ops DEFAULT FOR TYPE {t} USING hash AS\n"
      f"  OPERATOR 1 =,\n  FUNCTION 1 {t}_hash({t});")
    return "\n".join(out) + "\n"


def upgrade_body():
    parts = ["""-- ======================================================================
-- 0.2: encrypted column types (work on community PostgreSQL)
-- ======================================================================

-- EXECUTE on this function = right to read plain values of encrypted columns.
CREATE FUNCTION elliva_tde_decrypt_privilege() RETURNS boolean
  AS 'MODULE_PATHNAME', 'elliva_tde_decrypt_privilege' LANGUAGE C STABLE STRICT;
REVOKE ALL ON FUNCTION elliva_tde_decrypt_privilege() FROM PUBLIC;
COMMENT ON FUNCTION elliva_tde_decrypt_privilege() IS
  'GRANT EXECUTE on this function to roles that may read plain values of enc_* columns';

CREATE FUNCTION elliva_tde_data_key_exists() RETURNS boolean
  AS 'MODULE_PATHNAME', 'elliva_tde_data_key_exists' LANGUAGE C STABLE STRICT;
REVOKE ALL ON FUNCTION elliva_tde_data_key_exists() FROM PUBLIC;
"""]
    for t, base, src in TYPES_02:
        parts.append(type_sql(t, base, src))
    return "\n".join(parts)


def upgrade_body_03():
    parts = [UPGRADE_03_FUNCS]
    for t, base, src in TYPES_03:
        parts.append(type_sql(t, base, src))
    parts.append(UPGRADE_03_TAIL)
    return "\n".join(parts)


UPGRADE_03_FUNCS = """-- ======================================================================
-- 0.3: per-row encryption, more types, table-level encryption
-- ======================================================================

-- Re-encrypts a value whose ciphertext was already written to the same column
-- in the same statement (a constant in INSERT ... SELECT / UPDATE ... SET).
CREATE FUNCTION elliva_tde_rerandomize() RETURNS trigger
  AS 'MODULE_PATHNAME', 'elliva_tde_rerandomize' LANGUAGE C;

-- Key provider that runs an external command (Vault/OpenBao CLI, cloud KMS, HSM).
-- %o = operation (get|create), %k = key name. See tools/elliva-keyprovider-vault.sh.
CREATE FUNCTION elliva_tde_add_global_key_provider_command(provider_name text, command text)
RETURNS void
  AS 'MODULE_PATHNAME', 'elliva_tde_add_global_key_provider_command' LANGUAGE C VOLATILE STRICT;
REVOKE ALL ON FUNCTION elliva_tde_add_global_key_provider_command(text, text) FROM PUBLIC;
"""

UPGRADE_03_TAIL = r"""
-- ---------------------------------------------------------------- helpers

CREATE FUNCTION elliva_tde_has_enc_columns(rel regclass) RETURNS boolean
LANGUAGE sql STABLE AS $$
  SELECT EXISTS (
    SELECT 1 FROM pg_attribute a JOIN pg_type t ON t.oid = a.atttypid
     WHERE a.attrelid = rel AND a.attnum > 0 AND NOT a.attisdropped
       AND t.typnamespace = '@extschema@'::regnamespace
       AND t.typname LIKE 'enc\_%')
$$;

-- Attach the per-row encryption trigger (done automatically by the event trigger).
CREATE FUNCTION elliva_tde_protect_table(rel regclass) RETURNS boolean
LANGUAGE plpgsql AS $$
BEGIN
  IF (SELECT relkind FROM pg_class WHERE oid = rel) NOT IN ('r', 'p') THEN
    RETURN false;
  END IF;
  IF NOT @extschema@.elliva_tde_has_enc_columns(rel) THEN
    RETURN false;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_trigger WHERE tgrelid = rel AND tgname = 'zzz_elliva_tde_rerandomize') THEN
    RETURN false;
  END IF;
  -- "zzz_" so it fires after other BEFORE triggers that may change values
  EXECUTE format('CREATE TRIGGER zzz_elliva_tde_rerandomize BEFORE INSERT OR UPDATE ON %s '
                 'FOR EACH ROW EXECUTE FUNCTION @extschema@.elliva_tde_rerandomize()', rel);
  RETURN true;
END
$$;

CREATE FUNCTION elliva_tde_ddl_end() RETURNS event_trigger
LANGUAGE plpgsql AS $$
DECLARE
  r record;
BEGIN
  FOR r IN SELECT DISTINCT objid FROM pg_event_trigger_ddl_commands()
            WHERE classid = 'pg_class'::regclass AND object_type = 'table'
  LOOP
    PERFORM @extschema@.elliva_tde_protect_table(r.objid::regclass);
  END LOOP;
END
$$;

CREATE EVENT TRIGGER elliva_tde_ddl_end ON ddl_command_end
  WHEN TAG IN ('CREATE TABLE', 'ALTER TABLE', 'CREATE TABLE AS', 'SELECT INTO')
  EXECUTE FUNCTION elliva_tde_ddl_end();

-- Give every stored enc_* value of a table a fresh IV (fixes repeated
-- ciphertext written before 0.3). Rewrites every row.
CREATE FUNCTION elliva_tde_reencrypt_table(rel regclass) RETURNS bigint
LANGUAGE plpgsql AS $$
DECLARE
  cols text;
  n bigint;
BEGIN
  PERFORM @extschema@.elliva_tde_protect_table(rel);
  SELECT string_agg(format('%I = %I', a.attname, a.attname), ', ')
    INTO cols
    FROM pg_attribute a JOIN pg_type t ON t.oid = a.atttypid
   WHERE a.attrelid = rel AND a.attnum > 0 AND NOT a.attisdropped
     AND t.typnamespace = '@extschema@'::regnamespace AND t.typname LIKE 'enc\_%';
  IF cols IS NULL THEN
    RAISE NOTICE 'table % has no encrypted columns', rel;
    RETURN 0;
  END IF;
  PERFORM set_config('elliva_tde.reencrypt_all', 'on', true);
  EXECUTE format('UPDATE %s SET %s', rel, cols);
  GET DIAGNOSTICS n = ROW_COUNT;
  PERFORM set_config('elliva_tde.reencrypt_all', 'off', true);
  RETURN n;
END
$$;

-- Table-level encryption: convert every supported column of a table to its
-- encrypted type in one ALTER TABLE. Key columns (primary key, unique,
-- foreign key) are left alone unless include_keys is true.
-- preview => true only returns the statement.
CREATE FUNCTION elliva_tde_encrypt_table(rel regclass,
                                         include_keys boolean DEFAULT false,
                                         preview boolean DEFAULT false)
RETURNS text
LANGUAGE plpgsql AS $$
DECLARE
  c record;
  target text;
  parts text[] := '{}';
  skipped text[] := '{}';
  stmt text;
BEGIN
  FOR c IN
    SELECT a.attname, a.atttypid, a.atttypmod,
           EXISTS (SELECT 1 FROM pg_constraint k
                    WHERE k.conrelid = rel AND k.contype IN ('p', 'u', 'f')
                      AND a.attnum = ANY (k.conkey)) AS is_key
      FROM pg_attribute a
     WHERE a.attrelid = rel AND a.attnum > 0 AND NOT a.attisdropped AND a.attgenerated = ''
     ORDER BY a.attnum
  LOOP
    target := CASE c.atttypid
      WHEN 'text'::regtype        THEN 'enc_text'
      WHEN 'varchar'::regtype     THEN CASE WHEN c.atttypmod > 4
                                            THEN format('enc_varchar(%s)', c.atttypmod - 4)
                                            ELSE 'enc_varchar' END
      WHEN 'bytea'::regtype       THEN 'enc_bytea'
      WHEN 'jsonb'::regtype       THEN 'enc_jsonb'
      WHEN 'numeric'::regtype     THEN 'enc_numeric'
      WHEN 'int2'::regtype        THEN 'enc_int4'
      WHEN 'int4'::regtype        THEN 'enc_int4'
      WHEN 'int8'::regtype        THEN 'enc_int8'
      WHEN 'float4'::regtype      THEN 'enc_float8'
      WHEN 'float8'::regtype      THEN 'enc_float8'
      WHEN 'bool'::regtype        THEN 'enc_bool'
      WHEN 'uuid'::regtype        THEN 'enc_uuid'
      WHEN 'date'::regtype        THEN 'enc_date'
      WHEN 'timestamp'::regtype   THEN 'enc_timestamp'
      WHEN 'timestamptz'::regtype THEN 'enc_timestamptz'
      ELSE NULL END;
    CONTINUE WHEN target IS NULL;           -- already encrypted, or type not supported
    IF c.is_key AND NOT include_keys THEN
      skipped := skipped || c.attname::text;
      CONTINUE;
    END IF;
    parts := parts || format('ALTER COLUMN %I TYPE @extschema@.%s USING %I::@extschema@.%s',
                             c.attname, target, c.attname, target);
  END LOOP;

  IF array_length(skipped, 1) > 0 THEN
    RAISE NOTICE 'key columns left unencrypted: %', array_to_string(skipped, ', ');
  END IF;
  IF array_length(parts, 1) IS NULL THEN
    RAISE NOTICE 'nothing to encrypt in table %', rel;
    RETURN NULL;
  END IF;
  stmt := format('ALTER TABLE %s ', rel) || array_to_string(parts, ', ');
  IF NOT preview THEN
    EXECUTE stmt;
  END IF;
  RETURN stmt;
END
$$;

REVOKE ALL ON FUNCTION elliva_tde_reencrypt_table(regclass) FROM PUBLIC;
REVOKE ALL ON FUNCTION elliva_tde_encrypt_table(regclass, boolean, boolean) FROM PUBLIC;

-- protect tables that already have encrypted columns
DO $$
DECLARE
  r record;
BEGIN
  FOR r IN SELECT DISTINCT a.attrelid
             FROM pg_attribute a
             JOIN pg_type t ON t.oid = a.atttypid
             JOIN pg_class c ON c.oid = a.attrelid
            WHERE t.typnamespace = '@extschema@'::regnamespace AND t.typname LIKE 'enc\_%'
              AND c.relkind IN ('r', 'p') AND a.attnum > 0 AND NOT a.attisdropped
  LOOP
    PERFORM @extschema@.elliva_tde_protect_table(r.attrelid::regclass);
  END LOOP;
END
$$;
"""

UPGRADE_04 = r"""-- ======================================================================
-- 0.4: WAL-logged key changes, key cache, data-key rotation, compatibility views
-- ======================================================================

-- ---------------------------------------------------------------- key cache
CREATE FUNCTION elliva_tde_key_cache_info(
    OUT enabled boolean, OUT entries integer, OUT hits bigint, OUT provider_calls bigint)
RETURNS record
  AS 'MODULE_PATHNAME', 'elliva_tde_key_cache_info' LANGUAGE C VOLATILE STRICT;
CREATE FUNCTION elliva_tde_key_cache_reset() RETURNS void
  AS 'MODULE_PATHNAME', 'elliva_tde_key_cache_reset' LANGUAGE C VOLATILE STRICT;
REVOKE ALL ON FUNCTION elliva_tde_key_cache_info() FROM PUBLIC;
REVOKE ALL ON FUNCTION elliva_tde_key_cache_reset() FROM PUBLIC;

-- ---------------------------------------------------------------- data-key rotation
CREATE FUNCTION elliva_tde_rotate_data_key() RETURNS integer
  AS 'MODULE_PATHNAME', 'elliva_tde_rotate_data_key' LANGUAGE C VOLATILE STRICT;
CREATE FUNCTION elliva_tde_data_keys(OUT generation integer, OUT is_current boolean)
RETURNS SETOF record
  AS 'MODULE_PATHNAME', 'elliva_tde_data_keys' LANGUAGE C STABLE STRICT;
CREATE FUNCTION elliva_tde_key_generation(anyelement) RETURNS integer
  AS 'MODULE_PATHNAME', 'elliva_tde_key_generation' LANGUAGE C IMMUTABLE STRICT PARALLEL SAFE;
CREATE FUNCTION elliva_tde_delete_data_key(generation integer) RETURNS boolean
  AS 'MODULE_PATHNAME', 'elliva_tde_delete_data_key' LANGUAGE C VOLATILE STRICT;
REVOKE ALL ON FUNCTION elliva_tde_rotate_data_key() FROM PUBLIC;
REVOKE ALL ON FUNCTION elliva_tde_data_keys() FROM PUBLIC;
REVOKE ALL ON FUNCTION elliva_tde_delete_data_key(integer) FROM PUBLIC;

-- Re-encrypt every table of the current database that has encrypted columns
-- (new IV and the current data key for every value). Rewrites every row.
CREATE FUNCTION elliva_tde_reencrypt_database(OUT rel regclass, OUT rows_rewritten bigint)
RETURNS SETOF record
LANGUAGE plpgsql AS $$
DECLARE
  r record;
BEGIN
  FOR r IN SELECT DISTINCT a.attrelid::regclass AS t
             FROM pg_attribute a
             JOIN pg_type ty ON ty.oid = a.atttypid
             JOIN pg_class c ON c.oid = a.attrelid
            WHERE ty.typnamespace = '@extschema@'::regnamespace AND ty.typname LIKE 'enc\_%'
              AND c.relkind = 'r' AND a.attnum > 0 AND NOT a.attisdropped
            ORDER BY 1
  LOOP
    rel := r.t;
    rows_rewritten := @extschema@.elliva_tde_reencrypt_table(r.t);
    RETURN NEXT;
  END LOOP;
END
$$;
REVOKE ALL ON FUNCTION elliva_tde_reencrypt_database() FROM PUBLIC;

-- Retire a data-key generation once no stored value uses it any more.
CREATE FUNCTION elliva_tde_retire_data_key(generation integer) RETURNS boolean
LANGUAGE plpgsql AS $$
DECLARE
  c record;
  n bigint;
  still_used text[] := '{}';
BEGIN
  IF generation = 0 THEN
    RAISE EXCEPTION 'data key generation 0 cannot be retired'
      USING DETAIL = 'Generation 0 also holds the HMAC key used for equality and hash indexes.';
  END IF;
  IF EXISTS (SELECT 1 FROM @extschema@.elliva_tde_data_keys() k
              WHERE k.generation = elliva_tde_retire_data_key.generation AND k.is_current) THEN
    RAISE EXCEPTION 'data key generation % is the current generation', generation
      USING HINT = 'Run elliva_tde_rotate_data_key() first.';
  END IF;
  FOR c IN SELECT a.attrelid::regclass AS t, a.attname
             FROM pg_attribute a
             JOIN pg_type ty ON ty.oid = a.atttypid
             JOIN pg_class cl ON cl.oid = a.attrelid
            WHERE ty.typnamespace = '@extschema@'::regnamespace AND ty.typname LIKE 'enc\_%'
              AND cl.relkind = 'r' AND a.attnum > 0 AND NOT a.attisdropped
  LOOP
    EXECUTE format('SELECT count(*) FROM %s WHERE @extschema@.elliva_tde_key_generation(%I) = $1',
                   c.t, c.attname) INTO n USING generation;
    IF n > 0 THEN
      still_used := still_used || format('%s.%I (%s rows)', c.t, c.attname, n);
    END IF;
  END LOOP;
  IF array_length(still_used, 1) > 0 THEN
    RAISE EXCEPTION 'data key generation % is still used by %', generation, array_to_string(still_used, ', ')
      USING HINT = 'Run elliva_tde_reencrypt_database() first.';
  END IF;
  RETURN @extschema@.elliva_tde_delete_data_key(generation);
END
$$;
REVOKE ALL ON FUNCTION elliva_tde_retire_data_key(integer) FROM PUBLIC;

-- ---------------------------------------------------------------- compatibility views

-- INSTEAD OF trigger behind compatibility views.
-- TG_ARGV[0] = encrypted table, TG_ARGV[1] = primary-key columns (comma list, may be empty)
CREATE FUNCTION elliva_tde_compat_view_dml() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
  base text := TG_ARGV[0];
  pk text[] := CASE WHEN TG_ARGV[1] = '' THEN '{}'::text[] ELSE string_to_array(TG_ARGV[1], ',') END;
  newj jsonb;
  oldj jsonb;
  setcols text[] := '{}';
  cond text;
  k text;
BEGIN
  IF TG_OP = 'INSERT' THEN
    newj := jsonb_strip_nulls(to_jsonb(NEW));
    IF newj = '{}'::jsonb THEN
      EXECUTE format('INSERT INTO %s DEFAULT VALUES', base);
    ELSE
      EXECUTE format('INSERT INTO %s (%s) SELECT %s FROM jsonb_populate_record(NULL::%s, $1) r',
                     base,
                     (SELECT string_agg(quote_ident(key), ', ') FROM jsonb_object_keys(newj) key),
                     (SELECT string_agg('r.' || quote_ident(key), ', ') FROM jsonb_object_keys(newj) key),
                     base)
        USING newj;
    END IF;
    RETURN NEW;
  END IF;

  IF array_length(pk, 1) IS NULL THEN
    RAISE EXCEPTION 'UPDATE and DELETE through this view need a primary key on %', base;
  END IF;
  oldj := to_jsonb(OLD);
  SELECT string_agg(format('t.%I = o.%I', c, c), ' AND ') INTO cond FROM unnest(pk) c;

  IF TG_OP = 'UPDATE' THEN
    newj := to_jsonb(NEW);
    FOR k IN SELECT key FROM jsonb_object_keys(newj) key LOOP
      IF newj -> k IS DISTINCT FROM oldj -> k THEN
        setcols := setcols || k;
      END IF;
    END LOOP;
    IF array_length(setcols, 1) IS NULL THEN
      RETURN NEW;
    END IF;
    EXECUTE format('UPDATE %s t SET (%s) = (SELECT %s FROM jsonb_populate_record(NULL::%s, $1) r) '
                   'FROM jsonb_populate_record(NULL::%s, $2) o WHERE %s',
                   base,
                   (SELECT string_agg(quote_ident(c), ', ') FROM unnest(setcols) c),
                   (SELECT string_agg('r.' || quote_ident(c), ', ') FROM unnest(setcols) c),
                   base, base, cond)
      USING newj, oldj;
    RETURN NEW;
  END IF;

  EXECUTE format('DELETE FROM %s t USING jsonb_populate_record(NULL::%s, $1) o WHERE %s', base, base, cond)
    USING oldj;
  RETURN OLD;
END
$$;

-- Create a view that shows an encrypted table with its original column types.
-- swap => true renames the table to <name>_encrypted and gives the view the
-- table's name, so applications keep using the same name.
CREATE FUNCTION elliva_tde_create_compat_view(rel regclass, swap boolean DEFAULT false,
                                              view_name text DEFAULT NULL)
RETURNS regclass
LANGUAGE plpgsql AS $$
DECLARE
  nsp text;
  tname text;
  vname text;
  base_q text;
  cols text;
  pkcols text;
  c record;
  v regclass;
BEGIN
  SELECT n.nspname, cl.relname INTO nsp, tname
    FROM pg_class cl JOIN pg_namespace n ON n.oid = cl.relnamespace WHERE cl.oid = rel;

  IF swap THEN
    IF view_name IS NOT NULL THEN
      RAISE EXCEPTION 'use either swap or view_name';
    END IF;
    vname := tname;
    EXECUTE format('ALTER TABLE %I.%I RENAME TO %I', nsp, tname, tname || '_encrypted');
    base_q := format('%I.%I', nsp, tname || '_encrypted');
  ELSE
    vname := coalesce(view_name, tname || '_plain');
    base_q := format('%I.%I', nsp, tname);
  END IF;

  SELECT string_agg(
           CASE WHEN ty.typnamespace = '@extschema@'::regnamespace AND ty.typname LIKE 'enc\_%'
                THEN format('%I::%s AS %I', a.attname,
                            CASE WHEN ty.typname = 'enc_varchar' AND a.atttypmod >= 4
                                 THEN format('varchar(%s)', a.atttypmod - 4)
                                 ELSE format_type(to_regtype(substr(ty.typname, 5)), NULL) END,
                            a.attname)
                ELSE quote_ident(a.attname) END,
           ', ' ORDER BY a.attnum)
    INTO cols
    FROM pg_attribute a JOIN pg_type ty ON ty.oid = a.atttypid
   WHERE a.attrelid = rel AND a.attnum > 0 AND NOT a.attisdropped;

  SELECT coalesce(string_agg(a.attname, ',' ORDER BY k.ord), '')
    INTO pkcols
    FROM pg_constraint co
    CROSS JOIN LATERAL unnest(co.conkey) WITH ORDINALITY AS k(attnum, ord)
    JOIN pg_attribute a ON a.attrelid = co.conrelid AND a.attnum = k.attnum
   WHERE co.conrelid = rel AND co.contype = 'p';

  EXECUTE format('CREATE VIEW %I.%I WITH (security_invoker = true) AS SELECT %s FROM %s',
                 nsp, vname, cols, base_q);
  v := format('%I.%I', nsp, vname)::regclass;

  -- defaults of plain columns (identity/serial, now(), ...) carry over to the view
  FOR c IN SELECT a.attname, pg_get_expr(d.adbin, d.adrelid) AS expr
             FROM pg_attrdef d
             JOIN pg_attribute a ON a.attrelid = d.adrelid AND a.attnum = d.adnum
             JOIN pg_type ty ON ty.oid = a.atttypid
            WHERE d.adrelid = rel
              AND NOT (ty.typnamespace = '@extschema@'::regnamespace AND ty.typname LIKE 'enc\_%')
  LOOP
    EXECUTE format('ALTER VIEW %s ALTER COLUMN %I SET DEFAULT %s', v, c.attname, c.expr);
  END LOOP;

  EXECUTE format('CREATE TRIGGER elliva_tde_compat INSTEAD OF INSERT OR UPDATE OR DELETE ON %s '
                 'FOR EACH ROW EXECUTE FUNCTION @extschema@.elliva_tde_compat_view_dml(%L, %L)',
                 v, base_q, pkcols);
  EXECUTE format('COMMENT ON VIEW %s IS %L', v,
                 'elliva_tde compatibility view over ' || base_q || ' (original column types)');
  RETURN v;
END
$$;
REVOKE ALL ON FUNCTION elliva_tde_create_compat_view(regclass, boolean, text) FROM PUBLIC;
"""

BT_FAMILIES = [
    ("integer", ["int2", "int4", "int8"]),
    ("float", ["float4", "float8"]),
    ("numeric", ["numeric"]),
    ("text", ["text"]),
    ("bpchar", ["bpchar"]),
    ("bytea", ["bytea"]),
    ("bool", ["bool"]),
    ("oid", ["oid"]),
    ("uuid", ["uuid"]),
    ("datetime", ["date", "timestamp", "timestamptz"]),
    ("time", ["time"]),
    ("timetz", ["timetz"]),
    ("interval", ["interval"]),
    ("network", ["inet"]),
    ("jsonb", ["jsonb"]),
]

def btree_am_sql():
    out = ["-- ---------------------------------------------------------------- elliva_btree operator classes"]
    for fam, types in BT_FAMILIES:
        out.append(f"CREATE OPERATOR FAMILY elliva_{fam}_ops USING elliva_btree;")
        for l in types:
            for r in types:
                out.append(f"CREATE FUNCTION elliva_btcmp_{l}_{r}(bytea, bytea) RETURNS integer\n"
                           f"  AS 'MODULE_PATHNAME', 'elliva_btcmp' LANGUAGE C IMMUTABLE STRICT PARALLEL SAFE;")
        for t in types:
            out.append(f"CREATE OPERATOR CLASS elliva_{t}_ops DEFAULT FOR TYPE {t} USING elliva_btree FAMILY elliva_{fam}_ops AS\n"
                       f"  OPERATOR 1 <, OPERATOR 2 <=, OPERATOR 3 =, OPERATOR 4 >=, OPERATOR 5 >,\n"
                       f"  FUNCTION 1 ({t}, {t}) elliva_btcmp_{t}_{t}(bytea, bytea),\n"
                       f"  STORAGE bytea;")
        for l in types:
            for r in types:
                if l == r:
                    continue
                ops = ", ".join(f"OPERATOR {n} {op} ({l}, {r})" for n, op in
                                [(1, "<"), (2, "<="), (3, "="), (4, ">="), (5, ">")])
                out.append(f"ALTER OPERATOR FAMILY elliva_{fam}_ops USING elliva_btree ADD\n  {ops},\n"
                           f"  FUNCTION 1 ({l}, {r}) elliva_btcmp_{l}_{r}(bytea, bytea);")
    return "\n".join(out) + "\n"

UPGRADE_05_HEAD = r"""-- ======================================================================
-- 0.5: elliva_heap (encrypted tables) and elliva_btree (encrypted B-tree)
-- ======================================================================

CREATE FUNCTION elliva_heap_handler(internal) RETURNS table_am_handler
  AS 'MODULE_PATHNAME', 'elliva_heap_handler' LANGUAGE C;
CREATE ACCESS METHOD elliva_heap TYPE TABLE HANDLER elliva_heap_handler;
COMMENT ON ACCESS METHOD elliva_heap IS 'elliva_tde: heap with every row encrypted (AES-256-GCM)';

CREATE FUNCTION elliva_btree_handler(internal) RETURNS index_am_handler
  AS 'MODULE_PATHNAME', 'elliva_btree_handler' LANGUAGE C;
CREATE ACCESS METHOD elliva_btree TYPE INDEX HANDLER elliva_btree_handler;
COMMENT ON ACCESS METHOD elliva_btree IS 'elliva_tde: B-tree with encrypted keys, for elliva_heap tables';

"""

UPGRADE_05_TAIL = r"""
-- ---------------------------------------------------------------- statistics
-- Planner statistics keep sample values in pg_statistic unencrypted. Unless
-- elliva_tde.heap_statistics is on, columns of elliva_heap tables get
-- STATISTICS 0 (row counts are still collected).
CREATE FUNCTION elliva_tde_heap_hide_statistics(rel regclass) RETURNS integer
LANGUAGE plpgsql AS $$
DECLARE
  c record;
  n integer := 0;
  kind "char";
BEGIN
  SELECT relkind INTO kind FROM pg_class WHERE oid = rel;
  FOR c IN SELECT attname FROM pg_attribute
            WHERE attrelid = rel AND attnum > 0 AND NOT attisdropped
              AND coalesce(attstattarget::int, -1) <> 0
            ORDER BY attnum
  LOOP
    EXECUTE format('ALTER %s %s ALTER COLUMN %I SET STATISTICS 0',
                   CASE kind WHEN 'm' THEN 'MATERIALIZED VIEW' ELSE 'TABLE' END, rel, c.attname);
    n := n + 1;
  END LOOP;
  EXECUTE format('DELETE FROM pg_catalog.pg_statistic WHERE starelid = %s', rel::oid);
  RETURN n;
END
$$;
REVOKE ALL ON FUNCTION elliva_tde_heap_hide_statistics(regclass) FROM PUBLIC;

CREATE FUNCTION elliva_tde_heap_ddl_end() RETURNS event_trigger
LANGUAGE plpgsql AS $$
DECLARE
  r record;
BEGIN
  IF current_setting('elliva_tde.heap_statistics', true)::boolean THEN
    RETURN;
  END IF;
  FOR r IN SELECT DISTINCT c.objid::regclass AS rel
             FROM pg_event_trigger_ddl_commands() c
             JOIN pg_class k ON k.oid = c.objid
             JOIN pg_am a ON a.oid = k.relam
            WHERE c.classid = 'pg_class'::regclass AND a.amname = 'elliva_heap'
              AND k.relkind IN ('r', 'm')
  LOOP
    IF EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = r.rel AND attnum > 0
                 AND NOT attisdropped AND coalesce(attstattarget::int, -1) <> 0) THEN
      PERFORM @extschema@.elliva_tde_heap_hide_statistics(r.rel);
    END IF;
  END LOOP;
END
$$;

CREATE EVENT TRIGGER elliva_tde_heap_ddl_end ON ddl_command_end
  WHEN TAG IN ('CREATE TABLE', 'ALTER TABLE', 'CREATE TABLE AS', 'SELECT INTO',
               'CREATE MATERIALIZED VIEW')
  EXECUTE FUNCTION elliva_tde_heap_ddl_end();

-- ---------------------------------------------------------------- converting tables
-- Change the access method of an index in place (keeps constraints and
-- foreign keys pointing at it); REINDEX/rewrite must follow.
CREATE FUNCTION elliva_tde_heap_switch_index(idx regclass, to_elliva boolean) RETURNS void
LANGUAGE plpgsql AS $$
DECLARE
  target_am oid := CASE WHEN to_elliva THEN (SELECT oid FROM pg_am WHERE amname = 'elliva_btree')
                        ELSE (SELECT oid FROM pg_am WHERE amname = 'btree') END;
  x record;
  newcls oid[] := '{}';
  c oid;
  nc oid;
  i int;
  t oid;
BEGIN
  SELECT * INTO x FROM pg_index WHERE indexrelid = idx;
  IF x.indnatts <> x.indnkeyatts THEN
    RAISE EXCEPTION 'index % has INCLUDE columns, which elliva_btree does not support', idx;
  END IF;
  FOREACH c IN ARRAY x.indclass::oid[] LOOP
    SELECT n.oid INTO nc
      FROM pg_opclass o
      JOIN pg_opclass n ON n.opcintype = o.opcintype AND n.opcmethod = target_am AND n.opcdefault
     WHERE o.oid = c AND o.opcdefault;
    IF nc IS NULL THEN
      RAISE EXCEPTION 'index %: operator class % has no % equivalent', idx,
        (SELECT opcname FROM pg_opclass WHERE oid = c),
        CASE WHEN to_elliva THEN 'elliva_btree' ELSE 'btree' END
        USING HINT = 'Drop the index, convert the table, and create the index again.';
    END IF;
    newcls := newcls || nc;
  END LOOP;

  UPDATE pg_catalog.pg_class SET relam = target_am WHERE oid = idx;
  UPDATE pg_catalog.pg_index SET indclass = array_to_string(newcls, ' ')::oidvector
   WHERE indexrelid = idx;
  UPDATE pg_catalog.pg_depend d SET refobjid = n.new
    FROM (SELECT unnest(x.indclass::oid[]) AS old, unnest(newcls) AS new) n
   WHERE d.classid = 'pg_class'::regclass AND d.objid = idx
     AND d.refclassid = 'pg_opclass'::regclass AND d.refobjid = n.old;

  -- key column types: bytea in elliva_btree, the column (or opclass) type in btree
  FOR i IN 1 .. x.indnkeyatts LOOP
    IF to_elliva THEN
      t := 'bytea'::regtype;
    ELSIF x.indkey[i - 1] > 0 THEN
      SELECT atttypid INTO t FROM pg_attribute WHERE attrelid = x.indrelid AND attnum = x.indkey[i - 1];
    ELSE
      SELECT opcintype INTO t FROM pg_opclass WHERE oid = newcls[i];
    END IF;
    UPDATE pg_catalog.pg_attribute a
       SET atttypid = t, attlen = y.typlen, attbyval = y.typbyval, attalign = y.typalign,
           attstorage = y.typstorage, atttypmod = -1
      FROM pg_type y
     WHERE y.oid = t AND a.attrelid = idx AND a.attnum = i;
  END LOOP;
END
$$;
REVOKE ALL ON FUNCTION elliva_tde_heap_switch_index(regclass, boolean) FROM PUBLIC;

-- Encrypt a table: its B-tree indexes become elliva_btree, then the table is
-- rewritten as elliva_heap (ACCESS EXCLUSIVE lock for the duration).
CREATE FUNCTION elliva_tde_heap_encrypt_table(rel regclass) RETURNS void
LANGUAGE plpgsql AS $$
DECLARE
  i record;
BEGIN
  IF (SELECT a.amname FROM pg_class c JOIN pg_am a ON a.oid = c.relam WHERE c.oid = rel) = 'elliva_heap' THEN
    RAISE NOTICE 'table % is already elliva_heap', rel;
    RETURN;
  END IF;
  IF (SELECT relkind FROM pg_class WHERE oid = rel) NOT IN ('r', 'm') THEN
    RAISE EXCEPTION '% is not a table or materialized view', rel;
  END IF;
  EXECUTE format('LOCK TABLE %s IN ACCESS EXCLUSIVE MODE', rel);
  FOR i IN SELECT x.indexrelid::regclass AS idx, a.amname
             FROM pg_index x JOIN pg_class c ON c.oid = x.indexrelid JOIN pg_am a ON a.oid = c.relam
            WHERE x.indrelid = rel
  LOOP
    IF i.amname = 'btree' THEN
      PERFORM @extschema@.elliva_tde_heap_switch_index(i.idx, true);
    ELSIF i.amname NOT IN ('hash', 'elliva_btree')
          AND NOT current_setting('elliva_tde.allow_plaintext_indexes')::boolean THEN
      RAISE EXCEPTION 'index % (%) would store plain values on an elliva_heap table', i.idx, i.amname
        USING HINT = 'Drop it first, or set elliva_tde.allow_plaintext_indexes = on.';
    END IF;
  END LOOP;
  EXECUTE format('ALTER %s %s SET ACCESS METHOD elliva_heap',
                 CASE WHEN (SELECT relkind FROM pg_class WHERE oid = rel) = 'm'
                      THEN 'MATERIALIZED VIEW' ELSE 'TABLE' END, rel);
  IF NOT current_setting('elliva_tde.heap_statistics')::boolean THEN
    PERFORM @extschema@.elliva_tde_heap_hide_statistics(rel);
  END IF;
END
$$;
REVOKE ALL ON FUNCTION elliva_tde_heap_encrypt_table(regclass) FROM PUBLIC;

-- Back to a plain heap table with btree indexes.
CREATE FUNCTION elliva_tde_heap_decrypt_table(rel regclass) RETURNS void
LANGUAGE plpgsql AS $$
DECLARE
  i record;
BEGIN
  IF (SELECT a.amname FROM pg_class c JOIN pg_am a ON a.oid = c.relam WHERE c.oid = rel) <> 'elliva_heap' THEN
    RAISE NOTICE 'table % is not elliva_heap', rel;
    RETURN;
  END IF;
  EXECUTE format('LOCK TABLE %s IN ACCESS EXCLUSIVE MODE', rel);
  FOR i IN SELECT x.indexrelid::regclass AS idx
             FROM pg_index x JOIN pg_class c ON c.oid = x.indexrelid JOIN pg_am a ON a.oid = c.relam
            WHERE x.indrelid = rel AND a.amname = 'elliva_btree'
  LOOP
    PERFORM @extschema@.elliva_tde_heap_switch_index(i.idx, false);
  END LOOP;
  EXECUTE format('ALTER %s %s SET ACCESS METHOD heap',
                 CASE WHEN (SELECT relkind FROM pg_class WHERE oid = rel) = 'm'
                      THEN 'MATERIALIZED VIEW' ELSE 'TABLE' END, rel);
END
$$;
REVOKE ALL ON FUNCTION elliva_tde_heap_decrypt_table(regclass) FROM PUBLIC;

-- ---------------------------------------------------------------- data-key generations
CREATE FUNCTION elliva_tde_heap_generations(rel regclass, OUT generation integer, OUT items bigint)
RETURNS SETOF record
  AS 'MODULE_PATHNAME', 'elliva_tde_heap_generations' LANGUAGE C VOLATILE STRICT;
REVOKE ALL ON FUNCTION elliva_tde_heap_generations(regclass) FROM PUBLIC;

-- Retiring a generation now also checks elliva_heap tables and their indexes.
CREATE OR REPLACE FUNCTION elliva_tde_retire_data_key(generation integer) RETURNS boolean
LANGUAGE plpgsql AS $$
DECLARE
  c record;
  n bigint;
  still_used text[] := '{}';
BEGIN
  IF generation = 0 THEN
    RAISE EXCEPTION 'data key generation 0 cannot be retired'
      USING DETAIL = 'Generation 0 also holds the HMAC key used for equality and hash indexes.';
  END IF;
  IF EXISTS (SELECT 1 FROM @extschema@.elliva_tde_data_keys() k
              WHERE k.generation = elliva_tde_retire_data_key.generation AND k.is_current) THEN
    RAISE EXCEPTION 'data key generation % is the current generation', generation
      USING HINT = 'Run elliva_tde_rotate_data_key() first.';
  END IF;
  FOR c IN SELECT a.attrelid::regclass AS t, a.attname
             FROM pg_attribute a
             JOIN pg_type ty ON ty.oid = a.atttypid
             JOIN pg_class cl ON cl.oid = a.attrelid
            WHERE ty.typnamespace = '@extschema@'::regnamespace AND ty.typname LIKE 'enc\_%'
              AND cl.relkind = 'r' AND a.attnum > 0 AND NOT a.attisdropped
  LOOP
    EXECUTE format('SELECT count(*) FROM %s WHERE @extschema@.elliva_tde_key_generation(%I) = $1',
                   c.t, c.attname) INTO n USING generation;
    IF n > 0 THEN
      still_used := still_used || format('%s.%I (%s rows)', c.t, c.attname, n);
    END IF;
  END LOOP;
  FOR c IN SELECT k.oid::regclass AS t
             FROM pg_class k JOIN pg_am a ON a.oid = k.relam
            WHERE a.amname = 'elliva_heap' AND k.relkind IN ('r', 'm')
  LOOP
    SELECT g.items INTO n FROM @extschema@.elliva_tde_heap_generations(c.t) g
     WHERE g.generation = elliva_tde_retire_data_key.generation;
    IF n > 0 THEN
      still_used := still_used || format('%s (%s stored rows and index keys)', c.t, n);
    END IF;
  END LOOP;
  IF array_length(still_used, 1) > 0 THEN
    RAISE EXCEPTION 'data key generation % is still used by %', generation, array_to_string(still_used, ', ')
      USING HINT = 'Run elliva_tde_reencrypt_database(); for elliva_heap tables run SET elliva_tde.reencrypt_all = on; VACUUM FULL <table>;';
  END IF;
  RETURN @extschema@.elliva_tde_delete_data_key(generation);
END
$$;
REVOKE ALL ON FUNCTION elliva_tde_retire_data_key(integer) FROM PUBLIC;

-- What is encrypted: elliva_heap tables and whether each index keeps keys encrypted.
CREATE FUNCTION elliva_tde_heap_tables(OUT table_name regclass, OUT index_name regclass,
                                       OUT index_type name, OUT keys_encrypted boolean)
RETURNS SETOF record
LANGUAGE sql STABLE AS $$
  SELECT c.oid::regclass, x.indexrelid::regclass, ia.amname,
         CASE WHEN x.indexrelid IS NULL THEN NULL
              ELSE ia.amname IN ('elliva_btree', 'hash') END
    FROM pg_class c
    JOIN pg_am ta ON ta.oid = c.relam AND ta.amname = 'elliva_heap'
                     AND c.relkind IN ('r', 'm')
    LEFT JOIN pg_index x ON x.indrelid = c.oid
    LEFT JOIN pg_class ic ON ic.oid = x.indexrelid
    LEFT JOIN pg_am ia ON ia.oid = ic.relam
   ORDER BY 1, 2
$$;
"""

def upgrade_body_05():
    return UPGRADE_05_HEAD + btree_am_sql() + UPGRADE_05_TAIL

UPGRADE_06 = r"""-- ======================================================================
-- 0.6: encrypt every table (elliva_tde.encrypt_all_tables), default keys
-- ======================================================================

-- Convert every existing table and materialized view of this database to
-- elliva_heap. Each table is converted in its own subtransaction: one that
-- cannot be converted is reported and the others continue.
CREATE FUNCTION elliva_tde_encrypt_database(OUT table_name regclass, OUT status text, OUT detail text)
RETURNS SETOF record
LANGUAGE plpgsql AS $$
DECLARE
  r record;
BEGIN
  FOR r IN SELECT c.oid::regclass AS rel
             FROM pg_class c
             JOIN pg_namespace n ON n.oid = c.relnamespace
             LEFT JOIN pg_am a ON a.oid = c.relam
            WHERE c.relkind IN ('r', 'm')
              AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
              AND n.nspname NOT LIKE 'pg_temp%' AND n.nspname NOT LIKE 'pg_toast_temp%'
              AND coalesce(a.amname, '') <> 'elliva_heap'
              AND NOT EXISTS (SELECT 1 FROM pg_depend d
                               WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid
                                 AND d.deptype = 'e')
            ORDER BY pg_total_relation_size(c.oid)
  LOOP
    table_name := r.rel;
    BEGIN
      PERFORM @extschema@.elliva_tde_heap_encrypt_table(r.rel);
      status := 'encrypted';
      detail := NULL;
    EXCEPTION WHEN OTHERS THEN
      status := 'skipped';
      detail := SQLERRM;
    END;
    RETURN NEXT;
  END LOOP;
END
$$;
REVOKE ALL ON FUNCTION elliva_tde_encrypt_database() FROM PUBLIC;

-- Tables of this database that are still stored unencrypted.
CREATE FUNCTION elliva_tde_unencrypted_tables(OUT table_name regclass, OUT access_method name,
                                              OUT size text)
RETURNS SETOF record
LANGUAGE sql STABLE AS $$
  SELECT c.oid::regclass, a.amname, pg_size_pretty(pg_total_relation_size(c.oid))
    FROM pg_class c
    JOIN pg_namespace n ON n.oid = c.relnamespace
    LEFT JOIN pg_am a ON a.oid = c.relam
   WHERE c.relkind IN ('r', 'm')
     AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
     AND n.nspname NOT LIKE 'pg_temp%' AND n.nspname NOT LIKE 'pg_toast_temp%'
     AND coalesce(a.amname, '') <> 'elliva_heap'
   ORDER BY 1
$$;
"""

UPGRADE_07 = r"""-- ======================================================================
-- 0.7: online conversion of existing tables, planner, speed measurement
-- ======================================================================

CREATE FUNCTION elliva_tde_swap_relation(orig regclass, shadow regclass,
                                         orig_indexes regclass[], shadow_indexes regclass[])
RETURNS void AS 'MODULE_PATHNAME', 'elliva_tde_swap_relation' LANGUAGE C STRICT VOLATILE;
REVOKE ALL ON FUNCTION elliva_tde_swap_relation(regclass, regclass, regclass[], regclass[]) FROM PUBLIC;

-- one row per online conversion (kept after it finishes, for the record)
CREATE TABLE elliva_tde_conversions (
  relid          oid PRIMARY KEY,
  table_name     text NOT NULL,
  phase          text NOT NULL,          -- copy, catch-up, indexes, swap, done, aborted
  shadow         oid,
  log            oid,
  trigger_fn     oid,
  pk_columns     text[] NOT NULL,
  columns        text[] NOT NULL,
  blocks_total   bigint NOT NULL DEFAULT 0,
  blocks_done    bigint NOT NULL DEFAULT 0,
  rows_replayed  bigint NOT NULL DEFAULT 0,
  lock_attempts  integer NOT NULL DEFAULT 0,
  started        timestamptz NOT NULL DEFAULT now(),
  updated        timestamptz NOT NULL DEFAULT now(),
  finished       timestamptz,
  message        text
);
REVOKE ALL ON elliva_tde_conversions FROM PUBLIC;

CREATE VIEW elliva_tde_conversion_progress AS
  SELECT table_name, phase,
         round(100.0 * blocks_done / nullif(blocks_total, 0), 1) AS copied_pct,
         blocks_done, blocks_total, rows_replayed, lock_attempts,
         started, updated, finished,
         CASE WHEN phase = 'copy' AND blocks_done > 0 THEN
              (now() - started) * ((blocks_total - blocks_done)::float8 / blocks_done) END AS copy_time_left,
         message
    FROM @extschema@.elliva_tde_conversions
   ORDER BY started DESC;
REVOKE ALL ON elliva_tde_conversion_progress FROM PUBLIC;

-- Key columns used to replay changes: the primary key, else the replica identity index.
CREATE FUNCTION elliva_tde_online_key(rel regclass) RETURNS text[]
LANGUAGE sql STABLE AS $$
  SELECT array_agg(a.attname::text ORDER BY k.ord)
    FROM (SELECT x.indrelid, x.indkey
            FROM pg_index x
           WHERE x.indrelid = rel AND x.indisvalid AND x.indisunique AND x.indexprs IS NULL
             AND x.indpred IS NULL AND (x.indisprimary OR x.indisreplident)
           ORDER BY x.indisprimary DESC LIMIT 1) x
    CROSS JOIN LATERAL unnest(x.indkey) WITH ORDINALITY AS k(attnum, ord)
    JOIN pg_attribute a ON a.attrelid = x.indrelid AND a.attnum = k.attnum
$$;

-- Why a table cannot be converted (NULL when it can).
CREATE FUNCTION elliva_tde_conversion_blocker(rel regclass) RETURNS text
LANGUAGE plpgsql STABLE AS $$
DECLARE
  i record;
  c oid;
BEGIN
  IF (SELECT relkind FROM pg_class WHERE oid = rel) NOT IN ('r', 'm') THEN
    RETURN 'not a table';
  END IF;
  FOR i IN SELECT x.indexrelid::regclass AS idx, a.amname, x.indnatts, x.indnkeyatts, x.indclass
             FROM pg_index x JOIN pg_class ic ON ic.oid = x.indexrelid JOIN pg_am a ON a.oid = ic.relam
            WHERE x.indrelid = rel
  LOOP
    IF i.amname = 'btree' THEN
      IF i.indnatts <> i.indnkeyatts THEN
        RETURN format('index %s has INCLUDE columns', i.idx);
      END IF;
      FOREACH c IN ARRAY i.indclass::oid[] LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_opclass o
                         JOIN pg_opclass n ON n.opcintype = o.opcintype AND n.opcdefault
                         JOIN pg_am na ON na.oid = n.opcmethod AND na.amname = 'elliva_btree'
                        WHERE o.oid = c AND o.opcdefault) THEN
          RETURN format('index %s uses operator class %s, which has no encrypted equivalent',
                        i.idx, (SELECT opcname FROM pg_opclass WHERE oid = c));
        END IF;
      END LOOP;
    ELSIF i.amname NOT IN ('hash', 'elliva_btree')
          AND NOT coalesce(current_setting('elliva_tde.allow_plaintext_indexes', true)::boolean, false) THEN
      RETURN format('index %s (%s) would store plain values', i.idx, i.amname);
    END IF;
  END LOOP;
  IF EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = rel AND contype = 'x')
     AND NOT coalesce(current_setting('elliva_tde.allow_plaintext_indexes', true)::boolean, false) THEN
    RETURN 'exclusion constraint (its index would store plain values)';
  END IF;
  RETURN NULL;
END
$$;

-- Apply logged changes to the shadow table; returns the number of log rows applied.
-- Each round works on an exact set of log entries (by sequence number), so
-- entries committed meanwhile wait for the next round.
CREATE FUNCTION elliva_tde_online_replay(rel regclass, max_rows integer DEFAULT 100000) RETURNS bigint
LANGUAGE plpgsql AS $$
DECLARE
  c record;
  seqs bigint[];
  n bigint;
  keys text;
  cols text;
  s_eq text;
BEGIN
  SELECT * INTO c FROM @extschema@.elliva_tde_conversions WHERE relid = rel;
  EXECUTE format('SELECT array_agg(seq) FROM (SELECT seq FROM %s ORDER BY seq LIMIT %s) x',
                 c.log::regclass, max_rows) INTO seqs;
  IF seqs IS NULL THEN
    RETURN 0;
  END IF;
  SELECT string_agg(quote_ident(k), ', ') INTO keys FROM unnest(c.pk_columns) k;
  SELECT string_agg(quote_ident(k), ', ') INTO cols FROM unnest(c.columns) k;
  SELECT string_agg(format('s.%1$I = l.%1$I', k), ' AND ') INTO s_eq FROM unnest(c.pk_columns) k;
  EXECUTE format('DELETE FROM %s s USING (SELECT DISTINCT %s FROM %s WHERE seq = ANY ($1)) l WHERE %s',
                 c.shadow::regclass, keys, c.log::regclass, s_eq) USING seqs;
  EXECUTE format('INSERT INTO %s (%s) SELECT %s FROM ONLY %s WHERE (%s) IN (SELECT %s FROM %s WHERE seq = ANY ($1))',
                 c.shadow::regclass, cols, cols, rel, keys, keys, c.log::regclass) USING seqs;
  EXECUTE format('DELETE FROM %s WHERE seq = ANY ($1)', c.log::regclass) USING seqs;
  n := array_length(seqs, 1);
  UPDATE @extschema@.elliva_tde_conversions
     SET rows_replayed = rows_replayed + n, updated = now() WHERE relid = rel;
  RETURN n;
END
$$;

-- Set up the shadow table, change log and triggers (first step of an online conversion).
CREATE FUNCTION elliva_tde_online_prepare(rel regclass) RETURNS void
LANGUAGE plpgsql AS $prep$
DECLARE
  nsp text;
  pk text[];
  blocker text;
  att record;
  coldefs text[] := '{}';
  cols text[] := '{}';
  dropped text[] := '{}';
  t oid;
  sh regclass;
  lg regclass;
  fn oid;
  pkdefs text;
  pkvals_new text;
  reloptions text;
BEGIN
  IF (SELECT a.amname FROM pg_class c JOIN pg_am a ON a.oid = c.relam WHERE c.oid = rel) = 'elliva_heap' THEN
    RAISE EXCEPTION 'table % is already elliva_heap', rel;
  END IF;
  blocker := @extschema@.elliva_tde_conversion_blocker(rel);
  IF blocker IS NOT NULL THEN
    RAISE EXCEPTION 'table % cannot be encrypted: %', rel, blocker;
  END IF;
  pk := @extschema@.elliva_tde_online_key(rel);
  IF pk IS NULL THEN
    RAISE EXCEPTION 'online conversion of % needs a primary key or a replica identity index', rel
      USING HINT = 'Use SELECT elliva_tde_heap_encrypt_table(...) in a maintenance window instead.';
  END IF;
  SELECT n.nspname INTO nsp FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.oid = rel;

  -- the shadow table has the same physical column layout, dropped columns included
  FOR att IN SELECT attnum, attname, attisdropped, atttypid, atttypmod, attcollation, attlen, attalign, attbyval
             FROM pg_attribute WHERE attrelid = rel AND attnum > 0 ORDER BY attnum
  LOOP
    IF att.attisdropped THEN
      SELECT y.oid INTO t FROM pg_type y
       WHERE y.typlen = att.attlen AND y.typalign = att.attalign AND y.typbyval = att.attbyval
         AND y.typtype = 'b' AND y.typisdefined AND y.typinput <> 0
       ORDER BY y.oid LIMIT 1;
      coldefs := coldefs || format('elliva_dropped_%s %s', att.attnum, format_type(t, NULL));
      dropped := dropped || format('elliva_dropped_%s', att.attnum);
    ELSE
      coldefs := coldefs || format('%I %s%s', att.attname, format_type(att.atttypid, att.atttypmod),
                   CASE WHEN att.attcollation <> 0 AND att.attcollation <> (SELECT typcollation FROM pg_type WHERE oid = att.atttypid)
                        THEN ' COLLATE ' || att.attcollation::regcollation::text ELSE '' END);
      cols := cols || att.attname::text;
    END IF;
  END LOOP;
  SELECT array_to_string(c.reloptions, ', ') INTO reloptions FROM pg_class c WHERE c.oid = rel;
  EXECUTE format('CREATE TABLE %I.%I (%s) USING elliva_heap%s',
                 nsp, 'elliva_shadow_' || rel::oid, array_to_string(coldefs, ', '),
                 CASE WHEN reloptions IS NOT NULL THEN ' WITH (' || reloptions || ')' ELSE '' END);
  sh := format('%I.%I', nsp, 'elliva_shadow_' || rel::oid)::regclass;
  IF array_length(dropped, 1) > 0 THEN
    EXECUTE format('ALTER TABLE %s %s', sh,
                   (SELECT string_agg(format('DROP COLUMN %I', d), ', ') FROM unnest(dropped) d));
  END IF;

  -- change log: key columns of every row inserted, updated or deleted from now on
  SELECT string_agg(format('%I %s', attname, format_type(atttypid, atttypmod)), ', ' ORDER BY array_position(pk, attname::text))
    INTO pkdefs FROM pg_attribute WHERE attrelid = rel AND attname::text = ANY (pk);
  EXECUTE format('CREATE TABLE %I.%I (seq bigserial, %s) USING elliva_heap', nsp, 'elliva_log_' || rel::oid, pkdefs);
  lg := format('%I.%I', nsp, 'elliva_log_' || rel::oid)::regclass;

  SELECT string_agg('r.' || quote_ident(k), ', ') INTO pkvals_new FROM unnest(pk) k;
  EXECUTE format($f$CREATE FUNCTION %I.%I() RETURNS trigger LANGUAGE plpgsql AS $body$
DECLARE r record;
BEGIN
  IF TG_OP = 'TRUNCATE' THEN
    RAISE EXCEPTION 'table %% is being encrypted online: TRUNCATE is blocked until the conversion ends', TG_TABLE_NAME
      USING HINT = 'Or stop it with CALL elliva_tde_encrypt_table_online_abort(...).';
  END IF;
  IF TG_OP IN ('UPDATE', 'DELETE') THEN
    r := OLD;
    INSERT INTO %s (%s) VALUES (%s);
  END IF;
  IF TG_OP IN ('INSERT', 'UPDATE') THEN
    r := NEW;
    INSERT INTO %s (%s) VALUES (%s);
  END IF;
  RETURN NULL;
END
$body$$f$,
    nsp, 'elliva_conv_' || rel::oid,
    lg, (SELECT string_agg(quote_ident(k), ', ') FROM unnest(pk) k), pkvals_new,
    lg, (SELECT string_agg(quote_ident(k), ', ') FROM unnest(pk) k), pkvals_new);
  fn := format('%I.%I()', nsp, 'elliva_conv_' || rel::oid)::regprocedure;
  EXECUTE format('CREATE TRIGGER zzz_elliva_conv AFTER INSERT OR UPDATE OR DELETE ON %s FOR EACH ROW EXECUTE FUNCTION %s',
                 rel, fn::regprocedure);
  EXECUTE format('CREATE TRIGGER zzz_elliva_conv_truncate BEFORE TRUNCATE ON %s FOR EACH STATEMENT EXECUTE FUNCTION %s',
                 rel, fn::regprocedure);

  DELETE FROM @extschema@.elliva_tde_conversions WHERE relid = rel;
  INSERT INTO @extschema@.elliva_tde_conversions
         (relid, table_name, phase, shadow, log, trigger_fn, pk_columns, columns, blocks_total)
  VALUES (rel, rel::text, 'copy', sh, lg, fn, pk, cols,
          pg_relation_size(rel) / current_setting('block_size')::bigint);
END
$prep$;

-- Remove the shadow table, log and triggers of an unfinished conversion.
CREATE PROCEDURE elliva_tde_encrypt_table_online_abort(rel regclass)
LANGUAGE plpgsql AS $$
DECLARE
  c record;
BEGIN
  SELECT * INTO c FROM @extschema@.elliva_tde_conversions WHERE relid = rel;
  IF NOT FOUND OR c.phase IN ('done', 'aborted') THEN
    RAISE NOTICE 'no unfinished conversion for %', rel;
    RETURN;
  END IF;
  EXECUTE format('DROP TRIGGER IF EXISTS zzz_elliva_conv ON %s', rel);
  EXECUTE format('DROP TRIGGER IF EXISTS zzz_elliva_conv_truncate ON %s', rel);
  IF c.trigger_fn IS NOT NULL AND EXISTS (SELECT 1 FROM pg_proc WHERE oid = c.trigger_fn) THEN
    EXECUTE format('DROP FUNCTION %s', c.trigger_fn::regprocedure);
  END IF;
  IF EXISTS (SELECT 1 FROM pg_class WHERE oid = c.shadow) THEN
    EXECUTE format('DROP TABLE %s', c.shadow::regclass);
  END IF;
  IF EXISTS (SELECT 1 FROM pg_class WHERE oid = c.log) THEN
    EXECUTE format('DROP TABLE %s', c.log::regclass);
  END IF;
  UPDATE @extschema@.elliva_tde_conversions
     SET phase = 'aborted', finished = now(), updated = now() WHERE relid = rel;
END
$$;

-- Encrypt a table while applications keep reading and writing it.
-- Copies the rows into an encrypted shadow table in batches (one transaction
-- each), replays changes captured by a trigger, builds the indexes, then
-- swaps storage under a short ACCESS EXCLUSIVE lock (retried on lock_timeout).
-- The table keeps its OID, constraints, foreign keys, grants and dependants.
-- Run with CALL, outside a transaction block. Interrupted runs resume.
CREATE PROCEDURE elliva_tde_encrypt_table_online(rel regclass, batch_blocks integer DEFAULT 2000,
                                                 lock_wait text DEFAULT '2s', max_attempts integer DEFAULT 60)
LANGUAGE plpgsql AS $$
DECLARE
  c record;
  b bigint;
  n bigint;
  rounds int := 0;
  cols text;
  i record;
  oidx regclass[];
  sidx regclass[];
  def text;
  swapped boolean := false;
  attempt int := 0;
BEGIN
  SELECT * INTO c FROM @extschema@.elliva_tde_conversions WHERE relid = rel;
  IF NOT FOUND OR c.phase IN ('done', 'aborted') THEN
    PERFORM @extschema@.elliva_tde_online_prepare(rel);
    COMMIT;
    SELECT * INTO c FROM @extschema@.elliva_tde_conversions WHERE relid = rel;
    RAISE NOTICE 'elliva_tde: % copy started (% blocks)', rel, c.blocks_total;
  ELSE
    RAISE NOTICE 'elliva_tde: % resuming in phase % (% of % blocks copied)', rel, c.phase, c.blocks_done, c.blocks_total;
  END IF;
  SELECT string_agg(quote_ident(k), ', ') INTO cols FROM unnest(c.columns) k;

  -- 1. copy in block ranges, one transaction each
  IF c.phase = 'copy' THEN
    b := c.blocks_done;
    WHILE b < c.blocks_total LOOP
      EXECUTE format('INSERT INTO %s (%s) SELECT %s FROM ONLY %s WHERE ctid >= ''(%s,0)''::tid AND ctid < ''(%s,0)''::tid',
                     c.shadow::regclass, cols, cols, rel, b, b + batch_blocks);
      b := least(b + batch_blocks, c.blocks_total);
      UPDATE @extschema@.elliva_tde_conversions SET blocks_done = b, updated = now() WHERE relid = rel;
      COMMIT;
    END LOOP;
    -- rows in blocks added after the start are in the log
    UPDATE @extschema@.elliva_tde_conversions SET phase = 'indexes', updated = now() WHERE relid = rel;
    COMMIT;
    c.phase := 'indexes';
  END IF;

  -- 2. first catch-up, then the indexes of the shadow table
  IF c.phase = 'indexes' THEN
    PERFORM @extschema@.elliva_tde_online_replay(rel);
    COMMIT;
    FOR i IN SELECT x.indexrelid, pg_get_indexdef(x.indexrelid) AS def, x.indisunique
               FROM pg_index x WHERE x.indrelid = rel ORDER BY x.indexrelid
    LOOP
      IF NOT EXISTS (SELECT 1 FROM pg_class WHERE relname = 'elliva_shidx_' || i.indexrelid
                       AND relnamespace = (SELECT relnamespace FROM pg_class WHERE oid = c.shadow)) THEN
        def := format('CREATE %sINDEX %I ON %s %s',
                      CASE WHEN i.indisunique THEN 'UNIQUE ' ELSE '' END,
                      'elliva_shidx_' || i.indexrelid, c.shadow::regclass,
                      substring(i.def FROM ' USING .*$'));
        EXECUTE def;
        COMMIT;
      END IF;
    END LOOP;
    UPDATE @extschema@.elliva_tde_conversions SET phase = 'catch-up', updated = now() WHERE relid = rel;
    COMMIT;
    c.phase := 'catch-up';
  END IF;

  -- 3. catch up until little is left
  IF c.phase IN ('catch-up', 'swap') THEN
    LOOP
      n := @extschema@.elliva_tde_online_replay(rel);
      COMMIT;
      rounds := rounds + 1;
      EXIT WHEN n < 1000 OR rounds >= 50;
    END LOOP;
    UPDATE @extschema@.elliva_tde_conversions SET phase = 'swap', updated = now() WHERE relid = rel;
    COMMIT;
  END IF;

  -- 4. swap under a short lock
  SELECT array_agg(x.indexrelid::regclass ORDER BY x.indexrelid),
         array_agg(format('%I.%I', n.nspname, 'elliva_shidx_' || x.indexrelid)::regclass ORDER BY x.indexrelid)
    INTO oidx, sidx
    FROM pg_index x, pg_class s JOIN pg_namespace n ON n.oid = s.relnamespace
   WHERE x.indrelid = rel AND s.oid = c.shadow;

  WHILE NOT swapped LOOP
    attempt := attempt + 1;
    BEGIN
      PERFORM set_config('lock_timeout', lock_wait, true);
      EXECUTE format('LOCK TABLE %s IN ACCESS EXCLUSIVE MODE', rel);
      PERFORM set_config('lock_timeout', '0', true);
      LOOP
        EXIT WHEN @extschema@.elliva_tde_online_replay(rel) = 0;
      END LOOP;
      EXECUTE format('DROP TRIGGER zzz_elliva_conv ON %s', rel);
      EXECUTE format('DROP TRIGGER zzz_elliva_conv_truncate ON %s', rel);
      PERFORM @extschema@.elliva_tde_swap_relation(rel, c.shadow::regclass,
                                                   coalesce(oidx, '{}'), coalesce(sidx, '{}'));
      FOR i IN SELECT x.indexrelid::regclass AS idx
                 FROM unnest(oidx) WITH ORDINALITY o(idx, ord)
                 JOIN pg_index x ON x.indexrelid = o.idx
                 JOIN pg_class k ON k.oid = x.indexrelid JOIN pg_am a ON a.oid = k.relam
                WHERE a.amname = 'elliva_btree'
      LOOP
        PERFORM @extschema@.elliva_tde_heap_switch_index(i.idx, true);
      END LOOP;
      EXECUTE format('DROP TABLE %s', c.shadow::regclass);
      EXECUTE format('DROP TABLE %s', c.log::regclass);
      EXECUTE format('DROP FUNCTION %s', c.trigger_fn::regprocedure);
      UPDATE @extschema@.elliva_tde_conversions
         SET phase = 'done', finished = now(), updated = now(), lock_attempts = attempt
       WHERE relid = rel;
      swapped := true;
    EXCEPTION WHEN lock_not_available THEN
      NULL;
    END;
    IF swapped THEN
      COMMIT;
      EXIT;
    END IF;
    UPDATE @extschema@.elliva_tde_conversions
       SET lock_attempts = attempt, updated = now(), message = 'waiting for the lock' WHERE relid = rel;
    COMMIT;
    IF attempt >= max_attempts THEN
      RAISE EXCEPTION 'could not lock % for the swap after % attempts', rel, attempt
        USING HINT = 'Call the procedure again later; the copy is kept and it resumes.';
    END IF;
    PERFORM pg_sleep(least(attempt, 10));
    PERFORM @extschema@.elliva_tde_online_replay(rel);
    COMMIT;
  END LOOP;

  IF NOT coalesce(current_setting('elliva_tde.heap_statistics', true)::boolean, false) THEN
    PERFORM @extschema@.elliva_tde_heap_hide_statistics(rel);
    COMMIT;
  END IF;
  RAISE NOTICE 'elliva_tde: % encrypted online (% changes replayed, % lock attempt(s))',
    rel, (SELECT rows_replayed FROM @extschema@.elliva_tde_conversions WHERE relid = rel), attempt;
END
$$;

-- Rows per second this server encrypts, in plain megabytes per second
-- (insert into an encrypted table with a primary key).
CREATE FUNCTION elliva_tde_measure_speed(sample_rows integer DEFAULT 50000) RETURNS numeric
LANGUAGE plpgsql AS $$
DECLARE
  t0 timestamptz;
  secs float8;
  bytes bigint;
BEGIN
  CREATE TEMP TABLE elliva_speed_test (id int PRIMARY KEY, name text, amount numeric, d date, note text)
    USING elliva_heap;
  SELECT sum(pg_column_size(r)) INTO bytes
    FROM (SELECT g, 'customer-' || g, g * 1.25, date '2020-01-01' + g % 1000, repeat('x', 40)
            FROM generate_series(1, sample_rows) g) r;
  t0 := clock_timestamp();
  INSERT INTO elliva_speed_test
    SELECT g, 'customer-' || g, g * 1.25, date '2020-01-01' + g % 1000, repeat('x', 40)
      FROM generate_series(1, sample_rows) g;
  secs := extract(epoch FROM clock_timestamp() - t0);
  DROP TABLE elliva_speed_test;
  RETURN round((bytes / 1048576.0 / greatest(secs, 0.001))::numeric, 1);
END
$$;

-- How each unencrypted table of this database would be converted, and roughly how long.
CREATE FUNCTION elliva_tde_encrypt_plan(small_table_mb integer DEFAULT 1024, speed_mb_s numeric DEFAULT NULL,
                                        OUT table_name regclass, OUT size_mb numeric, OUT method text,
                                        OUT est_seconds numeric, OUT reason text)
RETURNS SETOF record
LANGUAGE plpgsql AS $$
DECLARE
  r record;
  speed numeric := coalesce(speed_mb_s, @extschema@.elliva_tde_measure_speed());
  blocker text;
BEGIN
  FOR r IN SELECT c.oid::regclass AS rel, pg_total_relation_size(c.oid) AS bytes
             FROM pg_class c
             JOIN pg_namespace n ON n.oid = c.relnamespace
             LEFT JOIN pg_am a ON a.oid = c.relam
            WHERE c.relkind IN ('r', 'm')
              AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
              AND n.nspname NOT LIKE 'pg_temp%' AND n.nspname NOT LIKE 'pg_toast_temp%'
              AND coalesce(a.amname, '') <> 'elliva_heap'
              AND c.relname NOT LIKE 'elliva\_shadow\_%' AND c.relname NOT LIKE 'elliva\_log\_%'
              AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass
                                 AND d.objid = c.oid AND d.deptype = 'e')
            ORDER BY 2 DESC
  LOOP
    table_name := r.rel;
    size_mb := round(r.bytes / 1048576.0, 1);
    -- copying, index builds and catch-up: about 1.5x the plain write time
    est_seconds := round(size_mb / greatest(speed, 0.1) * 1.5, 0);
    blocker := @extschema@.elliva_tde_conversion_blocker(r.rel);
    IF blocker IS NOT NULL THEN
      method := 'blocked';
      reason := blocker;
      est_seconds := NULL;
    ELSIF size_mb < small_table_mb THEN
      method := 'rewrite';
      reason := 'small: locked for about the estimated time';
    ELSIF @extschema@.elliva_tde_online_key(r.rel) IS NOT NULL
          AND (SELECT relkind FROM pg_class WHERE oid = r.rel) = 'r' THEN
      method := 'online';
      reason := 'stays readable and writable; locked about a second for the swap';
    ELSE
      method := 'rewrite';
      reason := 'no primary key: locked for the whole rewrite';
    END IF;
    RETURN NEXT;
  END LOOP;
END
$$;
REVOKE ALL ON FUNCTION elliva_tde_encrypt_plan(integer, numeric) FROM PUBLIC;

-- elliva_tde_encrypt_database() and the listings ignore conversion helper tables.
CREATE OR REPLACE FUNCTION elliva_tde_unencrypted_tables(OUT table_name regclass, OUT access_method name,
                                                         OUT size text)
RETURNS SETOF record
LANGUAGE sql STABLE AS $$
  SELECT c.oid::regclass, a.amname, pg_size_pretty(pg_total_relation_size(c.oid))
    FROM pg_class c
    JOIN pg_namespace n ON n.oid = c.relnamespace
    LEFT JOIN pg_am a ON a.oid = c.relam
   WHERE c.relkind IN ('r', 'm')
     AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
     AND n.nspname NOT LIKE 'pg_temp%' AND n.nspname NOT LIKE 'pg_toast_temp%'
     AND coalesce(a.amname, '') <> 'elliva_heap'
     AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass
                        AND d.objid = c.oid AND d.deptype = 'e')
   ORDER BY 1
$$;
"""

def header(name, how):
    return (f"/* {name} */\n-- Copyright (c) 2026, Elliva Software Consulting\n-- Released under the PostgreSQL Licence; see LICENSE.\n"
            f"-- GENERATED by tools/gen_enc_types_sql.py - do not edit by hand.\n\n"
            f"\\echo Use \"{how}\" to load this file. \\quit\n\n")

UPGRADE_08 = r"""
-- ---------------------------------------------------------------- 0.8: HSM provider, audit log, security officer, compliance report

-- Key management can be given to members of this role (with
-- elliva_tde.separation_of_duties = on, only to them, and not to superusers).
DO $do$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'elliva_tde_security_officer') THEN
    CREATE ROLE elliva_tde_security_officer NOLOGIN;
  END IF;
END
$do$;
COMMENT ON ROLE elliva_tde_security_officer IS 'elliva_tde: may manage encryption keys (grant to key custodians, not to DBAs)';

CREATE FUNCTION elliva_tde_add_global_key_provider_pkcs11(provider_name text, module text, token text,
                                                         key_label text, pin_file text)
RETURNS void
  AS 'MODULE_PATHNAME', 'elliva_tde_add_global_key_provider_pkcs11' LANGUAGE C VOLATILE STRICT;
COMMENT ON FUNCTION elliva_tde_add_global_key_provider_pkcs11(text, text, text, text, text) IS
  'HSM key provider: principal keys are wrapped by the AES key key_label inside the HSM';
REVOKE ALL ON FUNCTION elliva_tde_add_global_key_provider_pkcs11(text, text, text, text, text) FROM PUBLIC;

-- audit log
CREATE FUNCTION elliva_tde_audit_records(
    OUT seq text, OUT logged_at text, OUT pid text, OUT database text, OUT session_user_name text,
    OUT current_user_name text, OUT client text, OUT operation text, OUT target text, OUT result text,
    OUT detail text, OUT prev_hash text, OUT hash text)
RETURNS SETOF record
  AS 'MODULE_PATHNAME', 'elliva_tde_audit_records' LANGUAGE C VOLATILE STRICT;
REVOKE ALL ON FUNCTION elliva_tde_audit_records() FROM PUBLIC;

CREATE FUNCTION elliva_tde_audit_log(
    OUT seq bigint, OUT logged_at timestamptz, OUT pid integer, OUT database text,
    OUT session_user_name text, OUT current_user_name text, OUT client text, OUT operation text,
    OUT target text, OUT result text, OUT detail text, OUT hash text)
RETURNS SETOF record
LANGUAGE sql VOLATILE AS $$
  SELECT r.seq::bigint, r.logged_at::timestamptz, r.pid::integer, r.database, r.session_user_name,
         r.current_user_name, r.client, r.operation, r.target, r.result, nullif(r.detail, ''), r.hash
    FROM @extschema@.elliva_tde_audit_records() r
$$;
COMMENT ON FUNCTION elliva_tde_audit_log() IS 'key operations recorded in $PGDATA/elliva_tde/audit.log (whole cluster)';
REVOKE ALL ON FUNCTION elliva_tde_audit_log() FROM PUBLIC;

CREATE FUNCTION elliva_tde_audit_verify(
    OUT records bigint, OUT valid boolean, OUT first_bad_line bigint, OUT last_hash text, OUT problem text)
RETURNS record
  AS 'MODULE_PATHNAME', 'elliva_tde_audit_verify' LANGUAGE C VOLATILE STRICT;
COMMENT ON FUNCTION elliva_tde_audit_verify() IS 'checks the hash chain of the audit log; compare last_hash with the SIEM copy';
REVOKE ALL ON FUNCTION elliva_tde_audit_verify() FROM PUBLIC;

CREATE FUNCTION elliva_tde_key_admin_check(OUT allowed boolean, OUT separation_of_duties boolean, OUT reason text)
RETURNS record
  AS 'MODULE_PATHNAME', 'elliva_tde_key_admin_check' LANGUAGE C STABLE STRICT;
COMMENT ON FUNCTION elliva_tde_key_admin_check() IS 'may the current user manage keys?';

-- compliance report for the current database
CREATE FUNCTION elliva_tde_compliance_report(max_key_age_days integer DEFAULT 365,
    OUT area text, OUT item text, OUT status text, OUT detail text)
RETURNS SETOF record
LANGUAGE plpgsql VOLATILE AS $$
DECLARE
  heap_am oid := (SELECT oid FROM pg_am WHERE amname = 'elliva_heap');
  btree_am oid := (SELECT oid FROM pg_am WHERE amname = 'elliva_btree');
  pk record;
  ptype text;
  n bigint;
  lst text;
  v record;
  s text;
BEGIN
  area := 'Extension'; item := 'version'; status := 'INFO';
  detail := @extschema@.elliva_tde_version() || ' on PostgreSQL ' || current_setting('server_version')
            || ', database ' || current_database();
  RETURN NEXT;

  -- ---------------------------------------------------------------- keys
  SELECT * INTO pk FROM @extschema@.elliva_tde_principal_key_info();
  area := 'Keys'; item := 'principal key';
  IF pk IS NULL OR pk.key_name IS NULL THEN
    status := 'FAIL'; detail := 'no principal key is set for this database';
    RETURN NEXT;
  ELSE
    status := 'PASS'; detail := format('key %s from provider %s (fingerprint %s)', pk.key_name, pk.provider_name, pk.fingerprint);
    RETURN NEXT;

    SELECT p.provider_type INTO ptype FROM @extschema@.elliva_tde_list_global_key_providers() p
     WHERE p.provider_name = pk.provider_name;
    item := 'key provider';
    IF ptype = 'pkcs11' THEN
      status := 'PASS'; detail := 'hardware security module (PKCS#11)';
    ELSIF ptype = 'command' THEN
      status := 'PASS'; detail := 'external key manager (command provider, e.g. Vault/OpenBao or KMS)';
    ELSE
      status := 'WARN'; detail := 'key file on the server; use an HSM or a key manager in production';
    END IF;
    RETURN NEXT;

    item := 'principal key age';
    BEGIN
      n := extract(day FROM now() - pk.set_at::timestamptz);
      status := CASE WHEN n <= max_key_age_days THEN 'PASS' ELSE 'WARN' END;
      detail := format('%s days since it was set (limit %s); last set %s', n, max_key_age_days, pk.set_at);
    EXCEPTION WHEN others THEN
      status := 'INFO'; detail := 'set at ' || pk.set_at;
    END;
    RETURN NEXT;

    item := 'principal key rotation';
    status := CASE WHEN pk.rotation_pending THEN 'FAIL' ELSE 'PASS' END;
    detail := CASE WHEN pk.rotation_pending THEN 'a rotation was interrupted; run elliva_tde_set_principal_key() again'
                   ELSE 'no unfinished rotation' END;
    RETURN NEXT;

    item := 'principal key reachable';
    BEGIN
      PERFORM @extschema@.elliva_tde_verify_principal_key();
      status := 'PASS'; detail := 'fetched from the provider and fingerprint verified';
    EXCEPTION WHEN others THEN
      status := 'FAIL'; detail := SQLERRM;
    END;
    RETURN NEXT;
  END IF;

  BEGIN
    SELECT count(*), max(generation) FILTER (WHERE is_current) INTO n, s FROM @extschema@.elliva_tde_data_keys();
    area := 'Keys'; item := 'data keys'; status := 'INFO';
    detail := format('%s generation(s), current %s', n, coalesce(s, '0'));
    RETURN NEXT;
  EXCEPTION WHEN others THEN
    NULL;
  END;

  -- ---------------------------------------------------------------- encryption coverage
  area := 'Encryption';
  item := 'encrypt all new tables';
  s := current_setting('elliva_tde.encrypt_all_tables', true);
  status := CASE WHEN s = 'on' THEN 'PASS' ELSE 'WARN' END;
  detail := 'elliva_tde.encrypt_all_tables = ' || coalesce(s, 'unknown');
  RETURN NEXT;

  SELECT count(*), string_agg(t, ', ' ORDER BY t) FILTER (WHERE rn <= 10) INTO n, lst
    FROM (SELECT c.oid::regclass::text AS t, row_number() OVER (ORDER BY c.oid::regclass::text) AS rn
            FROM pg_class c
            JOIN pg_namespace ns ON ns.oid = c.relnamespace
           WHERE c.relkind IN ('r', 'm') AND c.relpersistence <> 't'
             AND c.relam IS DISTINCT FROM heap_am
             AND ns.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
             AND ns.nspname NOT LIKE 'pg_temp%' AND ns.nspname NOT LIKE 'pg_toast_temp%'
             AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass
                                AND d.objid = c.oid AND d.deptype = 'e')) x;
  item := 'tables not encrypted';
  status := CASE WHEN n = 0 THEN 'PASS' ELSE 'FAIL' END;
  detail := CASE WHEN n = 0 THEN 'every user table uses elliva_heap'
                 ELSE format('%s table(s): %s%s', n, lst, CASE WHEN n > 10 THEN ', ...' ELSE '' END)
                      || '; convert with elliva_tde_encrypt_plan() / tools/elliva-encrypt-instance.sh' END;
  RETURN NEXT;

  SELECT count(*), string_agg(i, ', ' ORDER BY i) FILTER (WHERE rn <= 10) INTO n, lst
    FROM (SELECT ix.indexrelid::regclass::text || ' (' || am.amname || ')' AS i,
                 row_number() OVER (ORDER BY ix.indexrelid::regclass::text) AS rn
            FROM pg_index ix
            JOIN pg_class t ON t.oid = ix.indrelid
            JOIN pg_class ic ON ic.oid = ix.indexrelid
            JOIN pg_am am ON am.oid = ic.relam
           WHERE t.relam = heap_am AND ic.relam IS DISTINCT FROM btree_am) x;
  item := 'plaintext indexes on encrypted tables';
  status := CASE WHEN n = 0 THEN 'PASS' ELSE 'WARN' END;
  detail := CASE WHEN n = 0 THEN 'all indexes on encrypted tables are elliva_btree'
                 ELSE format('%s index(es) store plain values or hashes: %s', n, lst) END;
  RETURN NEXT;

  SELECT count(DISTINCT a.attrelid) INTO n
    FROM pg_attribute a JOIN pg_class t ON t.oid = a.attrelid
   WHERE t.relam = heap_am AND t.relkind IN ('r', 'm') AND a.attnum > 0 AND NOT a.attisdropped
     AND coalesce(a.attstattarget::int, -1) <> 0;
  item := 'planner statistics';
  status := CASE WHEN n = 0 THEN 'PASS' ELSE 'WARN' END;
  detail := CASE WHEN n = 0 THEN 'no sample values of encrypted tables kept in pg_statistic'
                 ELSE format('%s encrypted table(s) keep sample values in pg_statistic; see elliva_tde_heap_hide_statistics()', n) END;
  RETURN NEXT;

  item := 'plaintext indexes allowed';
  s := current_setting('elliva_tde.allow_plaintext_indexes', true);
  status := CASE WHEN coalesce(s, 'off') = 'off' THEN 'PASS' ELSE 'WARN' END;
  detail := 'elliva_tde.allow_plaintext_indexes = ' || coalesce(s, 'unknown');
  RETURN NEXT;

  SELECT count(*) INTO n
    FROM pg_attribute a JOIN pg_type ty ON ty.oid = a.atttypid
   WHERE ty.typnamespace = '@extschema@'::regnamespace AND ty.typname LIKE 'enc\_%'
     AND a.attnum > 0 AND NOT a.attisdropped;
  item := 'encrypted columns (enc_* types)'; status := 'INFO';
  detail := format('%s column(s)', n);
  RETURN NEXT;

  -- ---------------------------------------------------------------- access
  area := 'Access';
  item := 'separation of duties';
  s := current_setting('elliva_tde.separation_of_duties', true);
  status := CASE WHEN s = 'on' THEN 'PASS' ELSE 'WARN' END;
  detail := CASE WHEN s = 'on' THEN 'only security officers (not superusers) manage keys'
                 ELSE 'superusers can manage keys; set elliva_tde.separation_of_duties = on' END;
  RETURN NEXT;

  SELECT count(*), string_agg(r.rolname || CASE WHEN r.rolsuper THEN ' (superuser)' ELSE '' END, ', ' ORDER BY r.rolname)
    INTO n, lst
    FROM pg_auth_members m
    JOIN pg_roles o ON o.oid = m.roleid AND o.rolname = 'elliva_tde_security_officer'
    JOIN pg_roles r ON r.oid = m.member;
  item := 'security officers';
  status := CASE WHEN n = 0 THEN 'WARN' ELSE 'INFO' END;
  detail := CASE WHEN n = 0 THEN 'no members in elliva_tde_security_officer' ELSE lst END;
  RETURN NEXT;

  item := 'connections encrypted (ssl)';
  s := current_setting('ssl', true);
  status := CASE WHEN s = 'on' THEN 'PASS' ELSE 'WARN' END;
  detail := 'ssl = ' || coalesce(s, 'unknown');
  RETURN NEXT;

  -- ---------------------------------------------------------------- audit
  area := 'Audit';
  item := 'audit log';
  s := current_setting('elliva_tde.audit', true);
  status := CASE WHEN s = 'on' THEN 'PASS' ELSE 'FAIL' END;
  detail := 'elliva_tde.audit = ' || coalesce(s, 'unknown');
  RETURN NEXT;

  item := 'key access auditing';
  s := current_setting('elliva_tde.audit_key_access', true);
  status := CASE WHEN s = 'on' THEN 'PASS' ELSE 'WARN' END;
  detail := 'elliva_tde.audit_key_access = ' || coalesce(s, 'unknown');
  RETURN NEXT;

  SELECT * INTO v FROM @extschema@.elliva_tde_audit_verify();
  item := 'audit log integrity';
  status := CASE WHEN v.valid THEN 'PASS' ELSE 'FAIL' END;
  detail := CASE WHEN v.valid THEN format('%s record(s), hash chain intact; last hash %s', v.records, v.last_hash)
                 ELSE format('broken at line %s: %s', v.first_bad_line, v.problem) END;
  RETURN NEXT;
END
$$;
COMMENT ON FUNCTION elliva_tde_compliance_report(integer) IS 'encryption, key and audit checks for the current database';
REVOKE ALL ON FUNCTION elliva_tde_compliance_report(integer) FROM PUBLIC;

-- what security officers may run
GRANT EXECUTE ON FUNCTION
  elliva_tde_add_global_key_provider_file(text, text),
  elliva_tde_add_global_key_provider_command(text, text),
  elliva_tde_add_global_key_provider_pkcs11(text, text, text, text, text),
  elliva_tde_delete_global_key_provider(text),
  elliva_tde_list_global_key_providers(),
  elliva_tde_create_key(text, text),
  elliva_tde_set_principal_key(text, text),
  elliva_tde_principal_key_info(),
  elliva_tde_verify_principal_key(),
  elliva_tde_key_cache_info(),
  elliva_tde_key_cache_reset(),
  elliva_tde_rotate_data_key(),
  elliva_tde_data_keys(),
  elliva_tde_delete_data_key(integer),
  elliva_tde_audit_records(),
  elliva_tde_audit_log(),
  elliva_tde_audit_verify(),
  elliva_tde_compliance_report(integer)
TO elliva_tde_security_officer;
"""

UPGRADE_082 = r"""
-- ---------------------------------------------------------------- 0.8.2: cloud KMS providers, encrypted backups, key inventory

-- Members may make and open backup keys (elliva-backup.sh), nothing else.
DO $do$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'elliva_tde_backup_operator') THEN
    CREATE ROLE elliva_tde_backup_operator NOLOGIN;
  END IF;
END
$do$;
COMMENT ON ROLE elliva_tde_backup_operator IS 'elliva_tde: may create and open backup encryption keys';

-- cloud key providers ------------------------------------------------------
CREATE FUNCTION elliva_tde_add_global_key_provider_awskms(provider_name text, key_id text,
    region text DEFAULT NULL, profile text DEFAULT NULL, script text DEFAULT NULL)
RETURNS void
  AS 'MODULE_PATHNAME', 'elliva_tde_add_global_key_provider_awskms' LANGUAGE C VOLATILE;
COMMENT ON FUNCTION elliva_tde_add_global_key_provider_awskms(text, text, text, text, text) IS
  'AWS KMS (envelope): principal keys are wrapped by KMS key key_id; only the wrapped copy is kept in PGDATA';
REVOKE ALL ON FUNCTION elliva_tde_add_global_key_provider_awskms(text, text, text, text, text) FROM PUBLIC;

CREATE FUNCTION elliva_tde_add_global_key_provider_azurekv(provider_name text, vault text, key_name text,
    script text DEFAULT NULL)
RETURNS void
  AS 'MODULE_PATHNAME', 'elliva_tde_add_global_key_provider_azurekv' LANGUAGE C VOLATILE;
COMMENT ON FUNCTION elliva_tde_add_global_key_provider_azurekv(text, text, text, text) IS
  'Azure Key Vault (envelope): principal keys are wrapped by Key Vault key key_name; only the wrapped copy is kept in PGDATA';
REVOKE ALL ON FUNCTION elliva_tde_add_global_key_provider_azurekv(text, text, text, text) FROM PUBLIC;

CREATE FUNCTION elliva_tde_add_global_key_provider_aws_secrets(provider_name text, region text DEFAULT NULL,
    script text DEFAULT NULL)
RETURNS void
  AS 'MODULE_PATHNAME', 'elliva_tde_add_global_key_provider_aws_secrets' LANGUAGE C VOLATILE;
COMMENT ON FUNCTION elliva_tde_add_global_key_provider_aws_secrets(text, text, text) IS
  'AWS Secrets Manager: principal keys are stored as secrets (command provider)';
REVOKE ALL ON FUNCTION elliva_tde_add_global_key_provider_aws_secrets(text, text, text) FROM PUBLIC;

CREATE FUNCTION elliva_tde_add_global_key_provider_azure_secrets(provider_name text, vault text,
    script text DEFAULT NULL)
RETURNS void
  AS 'MODULE_PATHNAME', 'elliva_tde_add_global_key_provider_azure_secrets' LANGUAGE C VOLATILE;
COMMENT ON FUNCTION elliva_tde_add_global_key_provider_azure_secrets(text, text, text) IS
  'Azure Key Vault secrets: principal keys are stored as secrets (command provider)';
REVOKE ALL ON FUNCTION elliva_tde_add_global_key_provider_azure_secrets(text, text, text) FROM PUBLIC;

-- backup keys ---------------------------------------------------------------
CREATE FUNCTION elliva_tde_backup_key_create(kind text, label text, provider_name text, key_name text,
    OUT backup_id text, OUT data_key text, OUT header text)
RETURNS record
  AS 'MODULE_PATHNAME', 'elliva_tde_backup_key_create' LANGUAGE C VOLATILE STRICT;
COMMENT ON FUNCTION elliva_tde_backup_key_create(text, text, text, text) IS
  'new random key for one backup, wrapped by key_name of provider_name; used by elliva-backup.sh';
REVOKE ALL ON FUNCTION elliva_tde_backup_key_create(text, text, text, text) FROM PUBLIC;

CREATE FUNCTION elliva_tde_backup_key_open(header_or_backup_id text)
RETURNS text
  AS 'MODULE_PATHNAME', 'elliva_tde_backup_key_open' LANGUAGE C VOLATILE STRICT;
COMMENT ON FUNCTION elliva_tde_backup_key_open(text) IS
  'unwraps the key of a backup (for restore); needs access to the master key';
REVOKE ALL ON FUNCTION elliva_tde_backup_key_open(text) FROM PUBLIC;

CREATE FUNCTION elliva_tde_backup_key_finish(backup_id text, status text, bytes bigint DEFAULT NULL)
RETURNS void
  AS 'MODULE_PATHNAME', 'elliva_tde_backup_key_finish' LANGUAGE C VOLATILE;
REVOKE ALL ON FUNCTION elliva_tde_backup_key_finish(text, text, bigint) FROM PUBLIC;

CREATE FUNCTION elliva_tde_backup_keys(
    OUT backup_id text, OUT created_at text, OUT kind text, OUT label text, OUT database text,
    OUT provider_name text, OUT key_name text, OUT master_fingerprint text, OUT created_by text,
    OUT status text, OUT bytes text)
RETURNS SETOF record
  AS 'MODULE_PATHNAME', 'elliva_tde_backup_keys' LANGUAGE C VOLATILE STRICT;
REVOKE ALL ON FUNCTION elliva_tde_backup_keys() FROM PUBLIC;

CREATE VIEW elliva_tde_backups AS
  SELECT b.backup_id, b.created_at::timestamptz AS created_at, b.kind, b.label, b.database,
         b.provider_name, b.key_name, b.master_fingerprint, b.created_by, b.status,
         b.bytes::bigint AS bytes, pg_size_pretty(b.bytes::bigint) AS size
    FROM @extschema@.elliva_tde_backup_keys() b;
COMMENT ON VIEW elliva_tde_backups IS 'encrypted backups made with elliva-backup.sh and the keys protecting them (whole cluster)';
REVOKE ALL ON elliva_tde_backups FROM PUBLIC;

-- cluster-wide key listings -------------------------------------------------
CREATE FUNCTION elliva_tde_principal_keys_all(
    OUT database_oid oid, OUT database text, OUT provider_name text, OUT key_name text,
    OUT fingerprint text, OUT set_at text, OUT previous_provider text, OUT previous_key text)
RETURNS SETOF record
  AS 'MODULE_PATHNAME', 'elliva_tde_principal_keys_all' LANGUAGE C VOLATILE STRICT;
REVOKE ALL ON FUNCTION elliva_tde_principal_keys_all() FROM PUBLIC;

CREATE FUNCTION elliva_tde_data_keys_all(
    OUT database_oid oid, OUT database text, OUT generation integer, OUT is_current boolean,
    OUT relation_keys bigint)
RETURNS SETOF record
  AS 'MODULE_PATHNAME', 'elliva_tde_data_keys_all' LANGUAGE C VOLATILE STRICT;
REVOKE ALL ON FUNCTION elliva_tde_data_keys_all() FROM PUBLIC;

-- one table with every key: providers, principal keys, data keys, backup keys
CREATE FUNCTION elliva_tde_key_inventory_rows(
    OUT key_class text, OUT key_name text, OUT provider_name text, OUT provider_type text,
    OUT database text, OUT fingerprint text, OUT status text, OUT created_at timestamptz,
    OUT last_used timestamptz, OUT detail text)
RETURNS SETOF record
LANGUAGE plpgsql VOLATILE AS $$
DECLARE
  r record;
  uses jsonb := '{}';
  ptypes jsonb := '{}';
BEGIN
  -- last successful use of each provider/key, from the audit log (if readable)
  BEGIN
    SELECT coalesce(jsonb_object_agg(target, ts), '{}') INTO uses
      FROM (SELECT a.target, max(a.logged_at) AS ts
              FROM @extschema@.elliva_tde_audit_log() a
             WHERE a.result = 'ok'
               AND a.operation IN ('fetch_principal_key', 'set_principal_key', 'create_key')
             GROUP BY a.target) x;
  EXCEPTION WHEN others THEN
    uses := '{}';
  END;

  FOR r IN SELECT * FROM @extschema@.elliva_tde_list_global_key_providers() ORDER BY 1 LOOP
    ptypes := ptypes || jsonb_build_object(r.provider_name, r.provider_type);
    key_class := 'key provider'; key_name := NULL; provider_name := r.provider_name;
    provider_type := r.provider_type; database := NULL; fingerprint := NULL; status := 'configured';
    created_at := NULL; last_used := NULL;
    detail := CASE r.provider_type
                WHEN 'awskms'  THEN 'AWS KMS envelope; ' || r.options
                WHEN 'azurekv' THEN 'Azure Key Vault envelope; ' || r.options
                WHEN 'pkcs11'  THEN 'hardware security module; ' || r.options
                WHEN 'command' THEN 'external key manager; ' || r.options
                ELSE r.options END;
    RETURN NEXT;
  END LOOP;

  FOR r IN SELECT * FROM @extschema@.elliva_tde_principal_keys_all() ORDER BY database LOOP
    key_class := 'principal key'; key_name := r.key_name; provider_name := r.provider_name;
    provider_type := ptypes ->> r.provider_name; database := coalesce(r.database, 'oid ' || r.database_oid);
    fingerprint := r.fingerprint;
    status := CASE WHEN r.database IS NULL THEN 'database dropped' ELSE 'active' END;
    BEGIN created_at := r.set_at::timestamptz; EXCEPTION WHEN others THEN created_at := NULL; END;
    last_used := (uses ->> (r.provider_name || '/' || r.key_name))::timestamptz;
    detail := CASE WHEN r.database IS NULL
                   THEN 'database dropped; key files kept for point-in-time recovery of older backups'
                   ELSE 'wraps the data keys of database ' || r.database END;
    RETURN NEXT;
    IF r.previous_key IS NOT NULL THEN
      key_class := 'principal key'; key_name := r.previous_key; provider_name := r.previous_provider;
      provider_type := ptypes ->> r.previous_provider; fingerprint := NULL; status := 'previous';
      created_at := NULL;
      last_used := (uses ->> (r.previous_provider || '/' || r.previous_key))::timestamptz;
      detail := 'previous principal key (kept to read older WAL/backups)';
      RETURN NEXT;
    END IF;
  END LOOP;

  FOR r IN SELECT * FROM @extschema@.elliva_tde_data_keys_all() ORDER BY database, generation LOOP
    key_class := 'data key'; key_name := 'generation ' || r.generation; provider_name := NULL;
    provider_type := NULL; database := coalesce(r.database, 'oid ' || r.database_oid); fingerprint := NULL;
    status := CASE WHEN r.database IS NULL THEN 'database dropped'
                   WHEN r.is_current THEN 'current' ELSE 'retired' END; created_at := NULL; last_used := NULL;
    detail := format('encrypts enc_* values; %s relation key(s) in this database', r.relation_keys);
    RETURN NEXT;
  END LOOP;

  FOR r IN SELECT * FROM @extschema@.elliva_tde_backups ORDER BY created_at LOOP
    key_class := 'backup key'; key_name := r.backup_id; provider_name := r.provider_name;
    provider_type := ptypes ->> r.provider_name; database := r.database; fingerprint := r.master_fingerprint;
    status := r.status; created_at := r.created_at; last_used := NULL;
    detail := format('%s backup%s, wrapped by %s%s', r.kind, coalesce(' "' || r.label || '"', ''), r.key_name,
                     coalesce(', ' || r.size, ''));
    RETURN NEXT;
  END LOOP;
END
$$;
REVOKE ALL ON FUNCTION elliva_tde_key_inventory_rows() FROM PUBLIC;

CREATE VIEW elliva_tde_key_inventory AS SELECT * FROM @extschema@.elliva_tde_key_inventory_rows();
COMMENT ON VIEW elliva_tde_key_inventory IS 'every key of the cluster: providers, principal keys, data keys and backup keys (no key material)';
REVOKE ALL ON elliva_tde_key_inventory FROM PUBLIC;

-- logical restores: the dump creates the re-randomize triggers itself
CREATE OR REPLACE FUNCTION elliva_tde_ddl_end() RETURNS event_trigger
LANGUAGE plpgsql AS $$
DECLARE
  r record;
BEGIN
  IF current_setting('elliva_tde.restore_mode', true) = 'on' THEN
    RETURN;
  END IF;
  FOR r IN SELECT DISTINCT objid FROM pg_event_trigger_ddl_commands()
            WHERE classid = 'pg_class'::regclass AND object_type = 'table'
  LOOP
    PERFORM @extschema@.elliva_tde_protect_table(r.objid::regclass);
  END LOOP;
END
$$;

-- grants ----------------------------------------------------------------------
GRANT EXECUTE ON FUNCTION
  elliva_tde_add_global_key_provider_awskms(text, text, text, text, text),
  elliva_tde_add_global_key_provider_azurekv(text, text, text, text),
  elliva_tde_add_global_key_provider_aws_secrets(text, text, text),
  elliva_tde_add_global_key_provider_azure_secrets(text, text, text),
  elliva_tde_backup_key_create(text, text, text, text),
  elliva_tde_backup_key_open(text),
  elliva_tde_backup_key_finish(text, text, bigint),
  elliva_tde_backup_keys(),
  elliva_tde_principal_keys_all(),
  elliva_tde_data_keys_all(),
  elliva_tde_key_inventory_rows()
TO elliva_tde_security_officer;
GRANT SELECT ON elliva_tde_backups, elliva_tde_key_inventory TO elliva_tde_security_officer;

GRANT EXECUTE ON FUNCTION
  elliva_tde_backup_key_create(text, text, text, text),
  elliva_tde_backup_key_open(text),
  elliva_tde_backup_key_finish(text, text, bigint),
  elliva_tde_backup_keys()
TO elliva_tde_backup_operator;
GRANT SELECT ON elliva_tde_backups TO elliva_tde_backup_operator;
"""

def compliance_082():
    start = UPGRADE_08.index("CREATE FUNCTION elliva_tde_compliance_report")
    end = UPGRADE_08.index("$$;\n", start) + 4
    f = UPGRADE_08[start:end].replace("CREATE FUNCTION", "CREATE OR REPLACE FUNCTION", 1)
    old = """    IF ptype = 'pkcs11' THEN
      status := 'PASS'; detail := 'hardware security module (PKCS#11)';"""
    assert old in f
    f = f.replace(old, """    IF ptype = 'pkcs11' THEN
      status := 'PASS'; detail := 'hardware security module (PKCS#11)';
    ELSIF ptype = 'awskms' THEN
      status := 'PASS'; detail := 'AWS KMS (envelope; the master key never leaves KMS)';
    ELSIF ptype = 'azurekv' THEN
      status := 'PASS'; detail := 'Azure Key Vault (envelope; the master key never leaves Key Vault)';""")
    old2 = """  -- ---------------------------------------------------------------- audit
  area := 'Audit';"""
    assert old2 in f
    f = f.replace(old2, """  -- ---------------------------------------------------------------- backups
  area := 'Backups';
  BEGIN
    SELECT count(*) FILTER (WHERE b.status = 'completed'),
           max(b.created_at) FILTER (WHERE b.status = 'completed')::text,
           count(*) FILTER (WHERE b.status = 'failed')::text
      INTO n, lst, s
      FROM (SELECT * FROM @extschema@.elliva_tde_backups) b;
  EXCEPTION WHEN others THEN
    n := NULL;
  END;
  item := 'encrypted backups';
  IF n IS NULL THEN
    status := 'INFO'; detail := 'backup inventory not readable by this user';
  ELSIF n = 0 THEN
    status := 'WARN'; detail := 'no completed elliva-backup.sh backup recorded; plain pg_dump/pg_basebackup output is not encrypted';
  ELSE
    status := 'PASS'; detail := format('%s completed encrypted backup(s), latest %s; %s failed', n, lst, s);
  END IF;
  RETURN NEXT;

  -- ---------------------------------------------------------------- audit
  area := 'Audit';""")
    return f

v01 = open("elliva_tde--0.1.sql").read().split("\\quit", 1)[1]
b02 = upgrade_body()
b03 = upgrade_body_03()
b05 = upgrade_body_05()

files = {
    "elliva_tde--0.1--0.2.sql": header("elliva_tde--0.1--0.2.sql", "ALTER EXTENSION elliva_tde UPDATE TO '0.2'") + b02,
    "elliva_tde--0.2.sql": header("elliva_tde--0.2.sql", "CREATE EXTENSION elliva_tde") + v01 + "\n" + b02,
    "elliva_tde--0.2--0.3.sql": header("elliva_tde--0.2--0.3.sql", "ALTER EXTENSION elliva_tde UPDATE TO '0.3'") + b03,
    "elliva_tde--0.3.sql": header("elliva_tde--0.3.sql", "CREATE EXTENSION elliva_tde") + v01 + "\n" + b02 + "\n" + b03,
    "elliva_tde--0.3--0.4.sql": header("elliva_tde--0.3--0.4.sql", "ALTER EXTENSION elliva_tde UPDATE TO '0.4'") + UPGRADE_04,
    "elliva_tde--0.4.sql": header("elliva_tde--0.4.sql", "CREATE EXTENSION elliva_tde") + v01 + "\n" + b02 + "\n" + b03 + "\n" + UPGRADE_04,
    "elliva_tde--0.4--0.5.sql": header("elliva_tde--0.4--0.5.sql", "ALTER EXTENSION elliva_tde UPDATE TO '0.5'") + b05,
    "elliva_tde--0.5.sql": header("elliva_tde--0.5.sql", "CREATE EXTENSION elliva_tde") + v01 + "\n" + b02 + "\n" + b03 + "\n" + UPGRADE_04 + "\n" + b05,
    "elliva_tde--0.5--0.6.sql": header("elliva_tde--0.5--0.6.sql", "ALTER EXTENSION elliva_tde UPDATE TO '0.6'") + UPGRADE_06,
    "elliva_tde--0.6.sql": header("elliva_tde--0.6.sql", "CREATE EXTENSION elliva_tde") + v01 + "\n" + b02 + "\n" + b03 + "\n" + UPGRADE_04 + "\n" + b05 + "\n" + UPGRADE_06,
    "elliva_tde--0.6--0.7.sql": header("elliva_tde--0.6--0.7.sql", "ALTER EXTENSION elliva_tde UPDATE TO '0.7'") + UPGRADE_07,
    "elliva_tde--0.7.sql": header("elliva_tde--0.7.sql", "CREATE EXTENSION elliva_tde") + v01 + "\n" + b02 + "\n" + b03 + "\n" + UPGRADE_04 + "\n" + b05 + "\n" + UPGRADE_06 + "\n" + UPGRADE_07,
    "elliva_tde--0.7--0.8.sql": header("elliva_tde--0.7--0.8.sql", "ALTER EXTENSION elliva_tde UPDATE TO '0.8'") + UPGRADE_08,
    "elliva_tde--0.8.sql": header("elliva_tde--0.8.sql", "CREATE EXTENSION elliva_tde") + v01 + "\n" + b02 + "\n" + b03 + "\n" + UPGRADE_04 + "\n" + b05 + "\n" + UPGRADE_06 + "\n" + UPGRADE_07 + "\n" + UPGRADE_08,
    "elliva_tde--0.8--0.8.2.sql": header("elliva_tde--0.8--0.8.2.sql", "ALTER EXTENSION elliva_tde UPDATE TO '0.8.2'") + UPGRADE_082 + "\n" + compliance_082(),
    "elliva_tde--0.8.2.sql": header("elliva_tde--0.8.2.sql", "CREATE EXTENSION elliva_tde") + v01 + "\n" + b02 + "\n" + b03 + "\n" + UPGRADE_04 + "\n" + b05 + "\n" + UPGRADE_06 + "\n" + UPGRADE_07 + "\n" + UPGRADE_08 + "\n" + UPGRADE_082 + "\n" + compliance_082(),
}
for name, text in files.items():
    open(name, "w").write(text)
print("generated:", ", ".join(files))
