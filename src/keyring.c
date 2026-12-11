/*-------------------------------------------------------------------------
 *
 * keyring.c
 *	  Global key providers and the file key provider.
 *
 *	  $PGDATA/elliva_tde/providers holds one line per provider:
 *		<name> TAB <type> TAB <options> NEWLINE
 *
 *	  File provider: <options> is an absolute path to a key file holding
 *	  one line per key:  <key name> TAB <64 hex digits> NEWLINE
 *	  The key file is created with mode 0600. It is meant for development
 *	  and testing; production systems use a KMS provider.
 *
 *	  Command provider: <options> is a shell command template.
 *		%o  operation: "get" or "create"
 *		%k  key name (validated: letters, digits, '_', '-', '.')
 *		%%  a literal %
 *	  get:	  the command prints the key as 64 hex digits on stdout.
 *	  create: the command reads 64 hex digits on stdin and stores them.
 *	  Exit status 0 = success, 3 = key not found, 4 = key already exists,
 *	  anything else = error (details go to the server log via stderr).
 *	  The key never appears on a command line.
 *
 *	  Locking: callers hold elliva_tde_lock() (shared to read, exclusive
 *	  to change anything).
 *
 * Copyright (c) 2026, Elliva Software Consulting
 * Released under the PostgreSQL Licence; see LICENSE.
 *
 *-------------------------------------------------------------------------
 */
#include "postgres.h"

#include <sys/stat.h>
#include <sys/wait.h>

#include "elliva_crypto.h"
#include "elliva_kms.h"
#include "elliva_pkcs11.h"
#include "elliva_keys.h"
#include "lib/stringinfo.h"
#include "storage/fd.h"
#include "utils/memutils.h"

#define PROVIDERS_FILE "providers"
#define LINE_MAX_LEN (MAXPGPATH + 2 * ELLIVA_NAME_MAXLEN + 32)

const char *
elliva_provider_type_name(EllivaProviderType type)
{
	switch (type)
	{
		case ELLIVA_PROVIDER_FILE:
			return "file";
		case ELLIVA_PROVIDER_VAULT:
			return "vault";
		case ELLIVA_PROVIDER_KMIP:
			return "kmip";
		case ELLIVA_PROVIDER_COMMAND:
			return "command";
		case ELLIVA_PROVIDER_PKCS11:
			return "pkcs11";
		case ELLIVA_PROVIDER_AWSKMS:
			return "awskms";
		case ELLIVA_PROVIDER_AZUREKV:
			return "azurekv";
	}
	return "unknown";
}

static EllivaProviderType
provider_type_from_name(const char *s)
{
	if (strcmp(s, "file") == 0)
		return ELLIVA_PROVIDER_FILE;
	if (strcmp(s, "vault") == 0)
		return ELLIVA_PROVIDER_VAULT;
	if (strcmp(s, "kmip") == 0)
		return ELLIVA_PROVIDER_KMIP;
	if (strcmp(s, "command") == 0)
		return ELLIVA_PROVIDER_COMMAND;
	if (strcmp(s, "pkcs11") == 0)
		return ELLIVA_PROVIDER_PKCS11;
	if (strcmp(s, "awskms") == 0)
		return ELLIVA_PROVIDER_AWSKMS;
	if (strcmp(s, "azurekv") == 0)
		return ELLIVA_PROVIDER_AZUREKV;
	return 0;
}

static void
chomp(char *s)
{
	size_t		n = strlen(s);

	while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r'))
		s[--n] = '\0';
}

/* Returns a List of EllivaProvider *, palloc'd in the current context. */
List *
elliva_list_providers(void)
{
	char		path[MAXPGPATH];
	char		line[LINE_MAX_LEN];
	FILE	   *f;
	List	   *result = NIL;
	int			lineno = 0;

	elliva_tde_path(path, sizeof(path), PROVIDERS_FILE);
	f = AllocateFile(path, "r");
	if (f == NULL)
	{
		if (errno == ENOENT)
			return NIL;
		ereport(ERROR,
				(errcode_for_file_access(),
				 errmsg("could not open file \"%s\": %m", path)));
	}

	while (fgets(line, sizeof(line), f) != NULL)
	{
		char	   *save = NULL;
		char	   *name,
				   *type,
				   *opts;
		EllivaProvider *p;

		lineno++;
		chomp(line);
		if (line[0] == '\0')
			continue;
		name = strtok_r(line, "\t", &save);
		type = strtok_r(NULL, "\t", &save);
		opts = strtok_r(NULL, "", &save);
		if (!name || !type || !opts || !elliva_tde_valid_name(name) ||
			provider_type_from_name(type) == 0)
			ereport(ERROR,
					(errcode(ERRCODE_DATA_CORRUPTED),
					 errmsg("invalid line %d in \"%s\"", lineno, path)));

		p = palloc0(sizeof(EllivaProvider));
		strlcpy(p->name, name, sizeof(p->name));
		p->type = provider_type_from_name(type);
		strlcpy(p->options, opts, sizeof(p->options));
		result = lappend(result, p);
	}
	FreeFile(f);
	return result;
}

bool
elliva_get_provider(const char *name, EllivaProvider *out)
{
	ListCell   *lc;

	foreach(lc, elliva_list_providers())
	{
		EllivaProvider *p = lfirst(lc);

		if (strcmp(p->name, name) == 0)
		{
			*out = *p;
			return true;
		}
	}
	return false;
}

static void
write_providers(List *providers)
{
	char		path[MAXPGPATH];
	StringInfoData buf;
	ListCell   *lc;

	initStringInfo(&buf);
	foreach(lc, providers)
	{
		EllivaProvider *p = lfirst(lc);

		appendStringInfo(&buf, "%s\t%s\t%s\n", p->name,
						 elliva_provider_type_name(p->type), p->options);
	}
	elliva_tde_ensure_dir();
	elliva_tde_path(path, sizeof(path), PROVIDERS_FILE);
	elliva_tde_write_file_durable(path, buf.data, buf.len);
	pfree(buf.data);
}

static void
validate_options(EllivaProviderType type, const char *options)
{
	if (strchr(options, '\t') || strchr(options, '\n') || strchr(options, '\r'))
		ereport(ERROR,
				(errcode(ERRCODE_INVALID_PARAMETER_VALUE),
				 errmsg("key provider options must not contain tabs or line breaks")));

	if (type == ELLIVA_PROVIDER_FILE)
	{
		if (!is_absolute_path(options))
			ereport(ERROR,
					(errcode(ERRCODE_INVALID_PARAMETER_VALUE),
					 errmsg("key file path must be absolute: \"%s\"", options)));
		if (strlen(options) >= MAXPGPATH - 8)
			ereport(ERROR,
					(errcode(ERRCODE_INVALID_PARAMETER_VALUE),
					 errmsg("key file path is too long")));
	}
	else if (type == ELLIVA_PROVIDER_COMMAND)
	{
		if (strstr(options, "%k") == NULL || strstr(options, "%o") == NULL)
			ereport(ERROR,
					(errcode(ERRCODE_INVALID_PARAMETER_VALUE),
					 errmsg("key provider command must contain %%o (operation) and %%k (key name)")));
		if (strlen(options) >= MAXPGPATH - 2 * ELLIVA_NAME_MAXLEN)
			ereport(ERROR,
					(errcode(ERRCODE_INVALID_PARAMETER_VALUE),
					 errmsg("key provider command is too long")));
	}
	else if (type == ELLIVA_PROVIDER_PKCS11)
		elliva_pkcs11_validate_options(options);
	else if (type == ELLIVA_PROVIDER_AWSKMS || type == ELLIVA_PROVIDER_AZUREKV)
		elliva_kms_validate_options(type, options);
	else
		ereport(ERROR,
				(errcode(ERRCODE_FEATURE_NOT_SUPPORTED),
				 errmsg("key provider type \"%s\" is not available in this version",
						elliva_provider_type_name(type))));
}

void
elliva_add_provider(const char *name, EllivaProviderType type, const char *options)
{
	List	   *providers;
	EllivaProvider *p;
	ListCell   *lc;

	Assert(LWLockHeldByMeInMode(elliva_tde_lock(), LW_EXCLUSIVE));

	if (!elliva_tde_valid_name(name))
		ereport(ERROR,
				(errcode(ERRCODE_INVALID_PARAMETER_VALUE),
				 errmsg("invalid key provider name \"%s\"", name),
				 errdetail("Names are 1-%d characters: letters, digits, '_', '-', '.'.",
						   ELLIVA_NAME_MAXLEN)));
	validate_options(type, options);

	providers = elliva_list_providers();
	foreach(lc, providers)
	{
		if (strcmp(((EllivaProvider *) lfirst(lc))->name, name) == 0)
			ereport(ERROR,
					(errcode(ERRCODE_DUPLICATE_OBJECT),
					 errmsg("key provider \"%s\" already exists", name)));
	}

	p = palloc0(sizeof(EllivaProvider));
	strlcpy(p->name, name, sizeof(p->name));
	p->type = type;
	strlcpy(p->options, options, sizeof(p->options));
	providers = lappend(providers, p);
	write_providers(providers);
}

void
elliva_delete_provider(const char *name)
{
	List	   *providers;
	List	   *keep = NIL;
	ListCell   *lc;
	bool		found = false;

	Assert(LWLockHeldByMeInMode(elliva_tde_lock(), LW_EXCLUSIVE));

	if (elliva_provider_in_use(name))
		ereport(ERROR,
				(errcode(ERRCODE_OBJECT_IN_USE),
				 errmsg("key provider \"%s\" is used by a principal key", name),
				 errhint("Set a principal key from another provider in every database that uses it first.")));
	if (elliva_backup_keys_use_provider(name))
		ereport(ERROR,
				(errcode(ERRCODE_OBJECT_IN_USE),
				 errmsg("key provider \"%s\" is in use by encrypted backups", name),
				 errdetail("Backups listed in elliva_tde_backups need it to be restored.")));

	providers = elliva_list_providers();
	foreach(lc, providers)
	{
		EllivaProvider *p = lfirst(lc);

		if (strcmp(p->name, name) == 0)
			found = true;
		else
			keep = lappend(keep, p);
	}
	if (!found)
		ereport(ERROR,
				(errcode(ERRCODE_UNDEFINED_OBJECT),
				 errmsg("key provider \"%s\" does not exist", name)));
	write_providers(keep);
}

/* ------------------------------------------------------------------------
 * File provider
 * ------------------------------------------------------------------------
 */

static bool
hex_decode_key(const char *hex, unsigned char *out, size_t len)
{
	if (strlen(hex) != len * 2)
		return false;
	for (size_t i = 0; i < len; i++)
	{
		unsigned int b;

		if (sscanf(hex + 2 * i, "%2x", &b) != 1)
			return false;
		out[i] = (unsigned char) b;
	}
	return true;
}

/*
 * Read the key file. If want_name is given, copy that key into key_out and
 * return true when found. If all_lines is given, append the raw file
 * contents to it (for rewriting).
 */
static bool
file_provider_scan(const char *path, const char *want_name, unsigned char *key_out,
				   StringInfo all_lines)
{
	FILE	   *f;
	char		line[ELLIVA_NAME_MAXLEN + 2 * ELLIVA_PRINCIPAL_KEY_LEN + 16];
	bool		found = false;
	int			lineno = 0;

	f = AllocateFile(path, "r");
	if (f == NULL)
	{
		if (errno == ENOENT)
			return false;
		ereport(ERROR,
				(errcode_for_file_access(),
				 errmsg("could not open key file \"%s\": %m", path)));
	}

	while (fgets(line, sizeof(line), f) != NULL)
	{
		char	   *tab;

		lineno++;
		if (all_lines)
			appendStringInfoString(all_lines, line);
		chomp(line);
		if (line[0] == '\0')
			continue;
		tab = strchr(line, '\t');
		if (tab == NULL)
			ereport(ERROR,
					(errcode(ERRCODE_DATA_CORRUPTED),
					 errmsg("invalid line %d in key file \"%s\"", lineno, path)));
		*tab = '\0';
		if (want_name && strcmp(line, want_name) == 0)
		{
			if (!hex_decode_key(tab + 1, key_out, ELLIVA_PRINCIPAL_KEY_LEN))
				ereport(ERROR,
						(errcode(ERRCODE_DATA_CORRUPTED),
						 errmsg("key \"%s\" in key file \"%s\" is malformed", line, path)));
			found = true;
		}
		explicit_bzero(line, sizeof(line));
	}
	FreeFile(f);
	return found;
}

/* ------------------------------------------------------------------------
 * Command provider
 * ------------------------------------------------------------------------
 */

static char *
build_command(const char *tmpl, const char *op, const char *key_name)
{
	StringInfoData buf;

	initStringInfo(&buf);
	for (const char *p = tmpl; *p; p++)
	{
		if (p[0] == '%' && p[1] == 'k')
		{
			appendStringInfoString(&buf, key_name);	/* safe: validated name */
			p++;
		}
		else if (p[0] == '%' && p[1] == 'o')
		{
			appendStringInfoString(&buf, op);
			p++;
		}
		else if (p[0] == '%' && p[1] == '%')
		{
			appendStringInfoChar(&buf, '%');
			p++;
		}
		else
			appendStringInfoChar(&buf, *p);
	}
	return buf.data;
}

static int
command_exit_code(int rc)
{
	if (rc != -1 && WIFEXITED(rc))
		return WEXITSTATUS(rc);
	return -1;
}

static bool
command_provider_get(const EllivaProvider *prov, const char *key_name, unsigned char *key)
{
	char	   *cmd = build_command(prov->options, "get", key_name);
	char		line[2 * ELLIVA_PRINCIPAL_KEY_LEN + 8];
	char		junk[256];
	FILE	   *f;
	bool		have_line;
	int			rc;
	int			code;

	f = OpenPipeStream(cmd, "r");
	if (f == NULL)
		ereport(ERROR,
				(errcode_for_file_access(),
				 errmsg("could not run key provider command of \"%s\": %m", prov->name)));
	have_line = (fgets(line, sizeof(line), f) != NULL);
	while (fgets(junk, sizeof(junk), f) != NULL)
		;						/* drain the rest so the command can exit */
	rc = ClosePipeStream(f);
	code = command_exit_code(rc);

	if (code == 3)
	{
		explicit_bzero(line, sizeof(line));
		return false;
	}
	if (code != 0)
	{
		explicit_bzero(line, sizeof(line));
		ereport(ERROR,
				(errcode(ERRCODE_EXTERNAL_ROUTINE_EXCEPTION),
				 errmsg("key provider command of \"%s\" failed: %s",
						prov->name, rc == -1 ? "could not close pipe" : wait_result_to_str(rc)),
				 errhint("Check the server log for the command's error output.")));
	}
	chomp(line);
	if (!have_line || !hex_decode_key(line, key, ELLIVA_PRINCIPAL_KEY_LEN))
	{
		explicit_bzero(line, sizeof(line));
		ereport(ERROR,
				(errcode(ERRCODE_DATA_CORRUPTED),
				 errmsg("key provider command of \"%s\" returned a malformed key for \"%s\"",
						prov->name, key_name),
				 errdetail("Expected 64 hexadecimal digits on one line.")));
	}
	explicit_bzero(line, sizeof(line));
	return true;
}

static void
command_provider_create(const EllivaProvider *prov, const char *key_name)
{
	char	   *cmd = build_command(prov->options, "create", key_name);
	unsigned char key[ELLIVA_PRINCIPAL_KEY_LEN];
	char		hex[2 * ELLIVA_PRINCIPAL_KEY_LEN + 2];
	FILE	   *f;
	int			rc;
	int			code;

	elliva_random_bytes(key, sizeof(key));
	for (int i = 0; i < ELLIVA_PRINCIPAL_KEY_LEN; i++)
		sprintf(hex + 2 * i, "%02x", key[i]);
	hex[2 * ELLIVA_PRINCIPAL_KEY_LEN] = '\n';
	hex[2 * ELLIVA_PRINCIPAL_KEY_LEN + 1] = '\0';
	explicit_bzero(key, sizeof(key));

	f = OpenPipeStream(cmd, "w");
	if (f == NULL)
	{
		explicit_bzero(hex, sizeof(hex));
		ereport(ERROR,
				(errcode_for_file_access(),
				 errmsg("could not run key provider command of \"%s\": %m", prov->name)));
	}
	(void) fputs(hex, f);
	explicit_bzero(hex, sizeof(hex));
	rc = ClosePipeStream(f);
	code = command_exit_code(rc);

	if (code == 4)
		ereport(ERROR,
				(errcode(ERRCODE_DUPLICATE_OBJECT),
				 errmsg("key \"%s\" already exists in key provider \"%s\"", key_name, prov->name)));
	if (code != 0)
		ereport(ERROR,
				(errcode(ERRCODE_EXTERNAL_ROUTINE_EXCEPTION),
				 errmsg("key provider command of \"%s\" failed to create key \"%s\": %s",
						prov->name, key_name, rc == -1 ? "could not close pipe" : wait_result_to_str(rc)),
				 errhint("Check the server log for the command's error output.")));
}

void
elliva_provider_create_key(const EllivaProvider *prov, const char *key_name)
{
	unsigned char key[ELLIVA_PRINCIPAL_KEY_LEN];
	unsigned char dummy[ELLIVA_PRINCIPAL_KEY_LEN];
	StringInfoData buf;

	Assert(LWLockHeldByMeInMode(elliva_tde_lock(), LW_EXCLUSIVE));

	if (!elliva_tde_valid_name(key_name))
		ereport(ERROR,
				(errcode(ERRCODE_INVALID_PARAMETER_VALUE),
				 errmsg("invalid key name \"%s\"", key_name)));
	if (prov->type == ELLIVA_PROVIDER_COMMAND)
	{
		command_provider_create(prov, key_name);
		return;
	}
	if (prov->type == ELLIVA_PROVIDER_PKCS11)
	{
		elliva_pkcs11_create_key(prov, key_name);
		return;
	}
	if (prov->type == ELLIVA_PROVIDER_AWSKMS || prov->type == ELLIVA_PROVIDER_AZUREKV)
	{
		elliva_kms_create_key(prov, key_name);
		return;
	}
	if (prov->type != ELLIVA_PROVIDER_FILE)
		ereport(ERROR,
				(errcode(ERRCODE_FEATURE_NOT_SUPPORTED),
				 errmsg("key provider type \"%s\" is not available in this version",
						elliva_provider_type_name(prov->type))));

	initStringInfo(&buf);
	if (file_provider_scan(prov->options, key_name, dummy, &buf))
	{
		explicit_bzero(dummy, sizeof(dummy));
		ereport(ERROR,
				(errcode(ERRCODE_DUPLICATE_OBJECT),
				 errmsg("key \"%s\" already exists in key provider \"%s\"",
						key_name, prov->name)));
	}

	elliva_random_bytes(key, sizeof(key));
	if (buf.len > 0 && buf.data[buf.len - 1] != '\n')
		appendStringInfoChar(&buf, '\n');
	appendStringInfo(&buf, "%s\t", key_name);
	for (int i = 0; i < ELLIVA_PRINCIPAL_KEY_LEN; i++)
		appendStringInfo(&buf, "%02x", key[i]);
	appendStringInfoChar(&buf, '\n');
	explicit_bzero(key, sizeof(key));

	elliva_tde_write_file_durable(prov->options, buf.data, buf.len);
	explicit_bzero(buf.data, buf.len);
	pfree(buf.data);
}

bool
elliva_provider_get_key(const EllivaProvider *prov, const char *key_name, unsigned char *key)
{
	switch (prov->type)
	{
		case ELLIVA_PROVIDER_FILE:
			return file_provider_scan(prov->options, key_name, key, NULL);
		case ELLIVA_PROVIDER_COMMAND:
			return command_provider_get(prov, key_name, key);
		case ELLIVA_PROVIDER_PKCS11:
			return elliva_pkcs11_get_key(prov, key_name, key);
		case ELLIVA_PROVIDER_AWSKMS:
		case ELLIVA_PROVIDER_AZUREKV:
			return elliva_kms_get_key(prov, key_name, key);
		default:
			ereport(ERROR,
					(errcode(ERRCODE_FEATURE_NOT_SUPPORTED),
					 errmsg("key provider type \"%s\" is not available in this version",
							elliva_provider_type_name(prov->type))));
	}
	return false;				/* keep compiler quiet */
}
