/*-------------------------------------------------------------------------
 *
 * kmsenv.c
 *	  Cloud KMS key providers with envelope encryption: AWS KMS and
 *	  Azure Key Vault (keys).
 *
 *	  The master key never leaves the cloud KMS (HSM-backed there). Each
 *	  principal key is 256 random bits generated here, sent once to the KMS
 *	  to be encrypted ("wrapped"), and only the wrapped form is stored, in
 *	  $PGDATA/elliva_tde/kms_<provider>.keys. That file is WAL-logged, so
 *	  standbys and point-in-time recovery receive it; they need access to
 *	  the same KMS key to use it. Unwrapping needs one KMS call per key after
 *	  a server start (the shared key cache keeps the result).
 *
 *	  The KMS calls are made by small helper programs (tools/elliva-kms-aws.sh,
 *	  tools/elliva-kms-azure.sh) using the official CLI, run as
 *	      <script> wrap|unwrap <fixed arguments>
 *	  with the key (64 hex digits) or the wrapped blob on stdin and the
 *	  result on stdout. Nothing secret is ever put on a command line.
 *
 *	  Provider options (';'-separated name=value):
 *	    AWS:   script, key (key id, ARN or alias/...), region, profile
 *	    Azure: script, vault (vault name), key (key name)
 *
 * Copyright (c) 2026, Elliva Software Consulting
 * Released under the PostgreSQL Licence; see LICENSE.
 *
 *-------------------------------------------------------------------------
 */
#include "postgres.h"

#include <fcntl.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

#include "elliva_crypto.h"
#include "elliva_keys.h"
#include "elliva_kms.h"
#include "lib/stringinfo.h"
#include "miscadmin.h"
#include "storage/fd.h"

#define KMS_MAX_BLOB	4096	/* base64 text of a wrapped key, plus a key id */

typedef struct KmsOptions
{
	char		script[MAXPGPATH];
	char		key[512];
	char		region[64];
	char		profile[128];
	char		vault[128];
} KmsOptions;

/* ------------------------------------------------------------------------
 * Options
 * ------------------------------------------------------------------------
 */
static bool
safe_value(const char *v)
{
	for (const char *p = v; *p; p++)
		if (!(isalnum((unsigned char) *p) || strchr(":/._@-+=", *p)))
			return false;
	return true;
}

static void
parse_options(const char *options, KmsOptions *o)
{
	char	   *copy = pstrdup(options);
	char	   *save = NULL;

	memset(o, 0, sizeof(*o));
	for (char *item = strtok_r(copy, ";", &save); item; item = strtok_r(NULL, ";", &save))
	{
		char	   *eq = strchr(item, '=');
		char	   *dst = NULL;
		size_t		len = 0;

		if (eq == NULL)
			ereport(ERROR,
					(errcode(ERRCODE_INVALID_PARAMETER_VALUE),
					 errmsg("invalid KMS provider option \"%s\"", item)));
		*eq = '\0';
		if (strcmp(item, "script") == 0)
			dst = o->script, len = sizeof(o->script);
		else if (strcmp(item, "key") == 0)
			dst = o->key, len = sizeof(o->key);
		else if (strcmp(item, "region") == 0)
			dst = o->region, len = sizeof(o->region);
		else if (strcmp(item, "profile") == 0)
			dst = o->profile, len = sizeof(o->profile);
		else if (strcmp(item, "vault") == 0)
			dst = o->vault, len = sizeof(o->vault);
		else
			ereport(ERROR,
					(errcode(ERRCODE_INVALID_PARAMETER_VALUE),
					 errmsg("unknown KMS provider option \"%s\"", item)));
		if (strlen(eq + 1) >= len)
			ereport(ERROR,
					(errcode(ERRCODE_INVALID_PARAMETER_VALUE),
					 errmsg("KMS provider option \"%s\" is too long", item)));
		strlcpy(dst, eq + 1, len);
	}
	pfree(copy);
}

void
elliva_kms_validate_options(EllivaProviderType type, const char *options)
{
	KmsOptions	o;

	parse_options(options, &o);
	if (!o.script[0] || !is_absolute_path(o.script))
		ereport(ERROR,
				(errcode(ERRCODE_INVALID_PARAMETER_VALUE),
				 errmsg("KMS provider needs an absolute script path")));
	if (!o.key[0])
		ereport(ERROR,
				(errcode(ERRCODE_INVALID_PARAMETER_VALUE),
				 errmsg("KMS provider needs a key")));
	if (type == ELLIVA_PROVIDER_AZUREKV && !o.vault[0])
		ereport(ERROR,
				(errcode(ERRCODE_INVALID_PARAMETER_VALUE),
				 errmsg("Azure Key Vault provider needs a vault name")));
	if (!safe_value(o.script) || !safe_value(o.key) || !safe_value(o.region) ||
		!safe_value(o.profile) || !safe_value(o.vault))
		ereport(ERROR,
				(errcode(ERRCODE_INVALID_PARAMETER_VALUE),
				 errmsg("KMS provider values may contain only letters, digits and : / . _ @ - + =")));
}

char *
elliva_kms_make_options(EllivaProviderType type, const char *script, const char *key,
						const char *region, const char *profile, const char *vault)
{
	StringInfoData buf;

	initStringInfo(&buf);
	appendStringInfo(&buf, "script=%s;key=%s", script, key);
	if (region && region[0])
		appendStringInfo(&buf, ";region=%s", region);
	if (profile && profile[0])
		appendStringInfo(&buf, ";profile=%s", profile);
	if (vault && vault[0])
		appendStringInfo(&buf, ";vault=%s", vault);
	elliva_kms_validate_options(type, buf.data);
	return buf.data;
}

/* ------------------------------------------------------------------------
 * Running the helper: stdin in, stdout out, no shell
 * ------------------------------------------------------------------------
 */
static void
run_helper(const EllivaProvider *prov, const char *op,
		   const char *input, StringInfo output)
{
	KmsOptions	o;
	char	   *argv[16];
	int			argc = 0;
	int			in_pipe[2],
				out_pipe[2];
	pid_t		pid;
	int			status;
	ssize_t		n;
	char		buf[1024];

	parse_options(prov->options, &o);
	argv[argc++] = o.script;
	argv[argc++] = (char *) op;
	argv[argc++] = "--key";
	argv[argc++] = o.key;
	if (o.region[0])
	{
		argv[argc++] = "--region";
		argv[argc++] = o.region;
	}
	if (o.profile[0])
	{
		argv[argc++] = "--profile";
		argv[argc++] = o.profile;
	}
	if (o.vault[0])
	{
		argv[argc++] = "--vault";
		argv[argc++] = o.vault;
	}
	argv[argc] = NULL;

	if (pipe(in_pipe) != 0 || pipe(out_pipe) != 0)
		ereport(ERROR, (errmsg("could not create pipe: %m")));

	fflush(NULL);
	pid = fork();
	if (pid < 0)
		ereport(ERROR, (errmsg("could not fork KMS helper: %m")));
	if (pid == 0)
	{
		/* child: stdin from in_pipe, stdout to out_pipe, stderr to the server log */
		pqsignal(SIGPIPE, SIG_DFL);
		dup2(in_pipe[0], STDIN_FILENO);
		dup2(out_pipe[1], STDOUT_FILENO);
		close(in_pipe[0]);
		close(in_pipe[1]);
		close(out_pipe[0]);
		close(out_pipe[1]);
		execv(o.script, argv);
		fprintf(stderr, "elliva_tde: could not run %s: %s\n", o.script, strerror(errno));
		_exit(127);
	}
	close(in_pipe[0]);
	close(out_pipe[1]);
	/* inputs are a few hundred bytes: well below the pipe buffer */
	if (input && write(in_pipe[1], input, strlen(input)) < 0)
	{
		/* the helper may have exited early; its status tells why */
	}
	close(in_pipe[1]);

	while ((n = read(out_pipe[0], buf, sizeof(buf))) > 0)
	{
		if (output->len + n > KMS_MAX_BLOB)
			break;
		appendBinaryStringInfo(output, buf, n);
	}
	close(out_pipe[0]);
	while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
		;
	explicit_bzero(buf, sizeof(buf));

	while (output->len > 0 &&
		   (output->data[output->len - 1] == '\n' || output->data[output->len - 1] == '\r'))
		output->data[--output->len] = '\0';

	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
	{
		explicit_bzero(output->data, output->len);
		ereport(ERROR,
				(errcode(ERRCODE_EXTERNAL_ROUTINE_EXCEPTION),
				 errmsg("%s key provider \"%s\": %s failed (%s)",
						elliva_provider_type_name(prov->type), prov->name, op,
						wait_result_to_str(status)),
				 errhint("The helper's error output is in the server log; check its configuration file and access to the KMS key.")));
	}
	if (output->len == 0 || strchr(output->data, '\n') || strchr(output->data, '\t'))
		ereport(ERROR,
				(errcode(ERRCODE_DATA_CORRUPTED),
				 errmsg("%s key provider \"%s\": %s returned malformed output",
						elliva_provider_type_name(prov->type), prov->name, op)));
}

/* ------------------------------------------------------------------------
 * Wrapped-key store: one line "name<TAB>blob" per key
 * ------------------------------------------------------------------------
 */
static void
store_path(const EllivaProvider *prov, char *path)
{
	elliva_tde_path(path, MAXPGPATH, "kms_%s.keys", prov->name);
}

static char *
store_lookup(const EllivaProvider *prov, const char *key_name, StringInfo all)
{
	char		path[MAXPGPATH];
	char		line[ELLIVA_NAME_MAXLEN + KMS_MAX_BLOB + 8];
	char	   *found = NULL;
	FILE	   *f;

	store_path(prov, path);
	f = AllocateFile(path, "r");
	if (f == NULL)
	{
		if (errno == ENOENT)
			return NULL;
		ereport(ERROR, (errcode_for_file_access(), errmsg("could not open \"%s\": %m", path)));
	}
	while (fgets(line, sizeof(line), f) != NULL)
	{
		char	   *tab;
		size_t		n;

		if (all)
			appendStringInfoString(all, line);
		n = strlen(line);
		while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r'))
			line[--n] = '\0';
		tab = strchr(line, '\t');
		if (tab == NULL)
			continue;
		*tab = '\0';
		if (strcmp(line, key_name) == 0)
			found = pstrdup(tab + 1);
	}
	FreeFile(f);
	return found;
}

static void
hex_of(const unsigned char *in, size_t len, char *out)
{
	for (size_t i = 0; i < len; i++)
		sprintf(out + 2 * i, "%02x", in[i]);
	out[2 * len] = '\0';
}

static bool
unhex(const char *hex, unsigned char *out, size_t len)
{
	if (strlen(hex) != 2 * len)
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

static void
unwrap_blob(const EllivaProvider *prov, const char *key_name, const char *blob,
			unsigned char *key)
{
	StringInfoData out;
	StringInfoData in;
	bool		ok;

	initStringInfo(&out);
	initStringInfo(&in);
	appendStringInfo(&in, "%s\n", blob);
	run_helper(prov, "unwrap", in.data, &out);
	ok = unhex(out.data, key, ELLIVA_PRINCIPAL_KEY_LEN);
	explicit_bzero(out.data, out.len);
	if (!ok)
		ereport(ERROR,
				(errcode(ERRCODE_DATA_CORRUPTED),
				 errmsg("%s key provider \"%s\": key \"%s\" did not unwrap to 32 bytes",
						elliva_provider_type_name(prov->type), prov->name, key_name)));
}

bool
elliva_kms_get_key(const EllivaProvider *prov, const char *key_name, unsigned char *key)
{
	char	   *blob = store_lookup(prov, key_name, NULL);

	if (blob == NULL)
		return false;
	unwrap_blob(prov, key_name, blob, key);
	return true;
}

void
elliva_kms_create_key(const EllivaProvider *prov, const char *key_name)
{
	unsigned char key[ELLIVA_PRINCIPAL_KEY_LEN];
	unsigned char check[ELLIVA_PRINCIPAL_KEY_LEN];
	char		hex[2 * ELLIVA_PRINCIPAL_KEY_LEN + 2];
	StringInfoData blob;
	StringInfoData all;
	char		path[MAXPGPATH];
	bool		same;

	initStringInfo(&all);
	if (store_lookup(prov, key_name, &all) != NULL)
		ereport(ERROR,
				(errcode(ERRCODE_DUPLICATE_OBJECT),
				 errmsg("key \"%s\" already exists in key provider \"%s\"", key_name, prov->name)));

	elliva_random_bytes(key, sizeof(key));
	hex_of(key, sizeof(key), hex);
	strcat(hex, "\n");
	initStringInfo(&blob);
	PG_TRY();
	{
		run_helper(prov, "wrap", hex, &blob);
	}
	PG_FINALLY();
	{
		explicit_bzero(hex, sizeof(hex));
	}
	PG_END_TRY();

	/* prove the KMS can unwrap it before anything depends on it */
	unwrap_blob(prov, key_name, blob.data, check);
	same = memcmp(check, key, sizeof(key)) == 0;
	explicit_bzero(check, sizeof(check));
	explicit_bzero(key, sizeof(key));
	if (!same)
		ereport(ERROR,
				(errcode(ERRCODE_EXTERNAL_ROUTINE_EXCEPTION),
				 errmsg("%s key provider \"%s\": wrap/unwrap check failed",
						elliva_provider_type_name(prov->type), prov->name)));

	if (all.len > 0 && all.data[all.len - 1] != '\n')
		appendStringInfoChar(&all, '\n');
	appendStringInfo(&all, "%s\t%s\n", key_name, blob.data);
	elliva_tde_ensure_dir();
	store_path(prov, path);
	elliva_tde_write_file_durable(path, all.data, all.len);
}
