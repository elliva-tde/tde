/*-------------------------------------------------------------------------
 *
 * pkcs11.c
 *	  Key provider backed by a hardware security module (PKCS#11).
 *
 *	  The HSM holds an AES-256 wrapping key that never leaves it. Each
 *	  principal key is 256 random bits, encrypted by the HSM with that
 *	  wrapping key (CKM_AES_CBC_PAD, random IV), and only the wrapped form
 *	  is stored, in $PGDATA/elliva_tde/pkcs11_<provider>.keys. That file is
 *	  WAL-logged like the other key files, so standbys and point-in-time
 *	  recovery receive it; they need access to the same HSM key to use it.
 *	  A wrong or replaced wrapping key is caught by the principal-key
 *	  fingerprint check.
 *
 *	  Provider options (';'-separated):
 *	    module=/path/to/vendor-pkcs11.so
 *	    token=<token label> | slot:<slot id>
 *	    key=<label of the AES wrapping key in the HSM>
 *	    pin_file=/path/to/file with the user PIN (mode 0600, owned by postgres)
 *
 * Copyright (c) 2026, Elliva Software Consulting
 * Released under the PostgreSQL Licence; see LICENSE.
 *
 *-------------------------------------------------------------------------
 */
#include "postgres.h"

#include <dlfcn.h>
#include <sys/stat.h>

#include "elliva_crypto.h"
#include "elliva_keys.h"
#include "elliva_pkcs11.h"
#include "lib/stringinfo.h"
#include "miscadmin.h"
#include "pkcs11_min.h"
#include "storage/fd.h"

#define P11_IV_LEN		16
#define P11_WRAPPED_LEN	48		/* 32-byte key + 16 bytes of padding */
#define MAX_MODULES		4

typedef struct P11Options
{
	char		module[MAXPGPATH];
	char		token[128];
	char		key[128];
	char		pin_file[MAXPGPATH];
} P11Options;

typedef struct P11Module
{
	char		path[MAXPGPATH];
	void	   *dl;
	CK_FUNCTION_LIST *fl;
} P11Module;

static P11Module modules[MAX_MODULES];
static int	nmodules = 0;

/* ------------------------------------------------------------------------
 * Options
 * ------------------------------------------------------------------------
 */
static void
parse_options(const char *options, P11Options *o)
{
	char	   *copy = pstrdup(options);
	char	   *item;
	char	   *save = NULL;

	memset(o, 0, sizeof(*o));
	for (item = strtok_r(copy, ";", &save); item; item = strtok_r(NULL, ";", &save))
	{
		char	   *eq = strchr(item, '=');
		char	   *k,
				   *v;
		char	   *dst = NULL;
		size_t		dstlen = 0;

		while (*item == ' ')
			item++;
		if (*item == '\0')
			continue;
		if (eq == NULL)
			ereport(ERROR,
					(errcode(ERRCODE_INVALID_PARAMETER_VALUE),
					 errmsg("invalid PKCS#11 provider option \"%s\"", item),
					 errhint("Use name=value pairs separated by ';'.")));
		*eq = '\0';
		k = item;
		v = eq + 1;
		if (strcmp(k, "module") == 0)
			dst = o->module, dstlen = sizeof(o->module);
		else if (strcmp(k, "token") == 0)
			dst = o->token, dstlen = sizeof(o->token);
		else if (strcmp(k, "key") == 0)
			dst = o->key, dstlen = sizeof(o->key);
		else if (strcmp(k, "pin_file") == 0)
			dst = o->pin_file, dstlen = sizeof(o->pin_file);
		else
			ereport(ERROR,
					(errcode(ERRCODE_INVALID_PARAMETER_VALUE),
					 errmsg("unknown PKCS#11 provider option \"%s\"", k),
					 errhint("Options are module, token, key and pin_file.")));
		if (strlen(v) >= dstlen)
			ereport(ERROR,
					(errcode(ERRCODE_INVALID_PARAMETER_VALUE),
					 errmsg("PKCS#11 provider option \"%s\" is too long", k)));
		strlcpy(dst, v, dstlen);
	}
	pfree(copy);
}

void
elliva_pkcs11_validate_options(const char *options)
{
	P11Options o;

	parse_options(options, &o);
	if (!o.module[0] || !o.token[0] || !o.key[0] || !o.pin_file[0])
		ereport(ERROR,
				(errcode(ERRCODE_INVALID_PARAMETER_VALUE),
				 errmsg("PKCS#11 provider needs module, token, key and pin_file")));
	if (!is_absolute_path(o.module) || !is_absolute_path(o.pin_file))
		ereport(ERROR,
				(errcode(ERRCODE_INVALID_PARAMETER_VALUE),
				 errmsg("PKCS#11 module and pin_file paths must be absolute")));
}

/* Build the options string from the SQL function's arguments. */
char *
elliva_pkcs11_make_options(const char *module, const char *token,
						   const char *key, const char *pin_file)
{
	StringInfoData buf;
	const char *vals[4] = {module, token, key, pin_file};

	for (int i = 0; i < 4; i++)
		if (strchr(vals[i], ';') || strchr(vals[i], '='))
			ereport(ERROR,
					(errcode(ERRCODE_INVALID_PARAMETER_VALUE),
					 errmsg("PKCS#11 provider values must not contain ';' or '='")));
	initStringInfo(&buf);
	appendStringInfo(&buf, "module=%s;token=%s;key=%s;pin_file=%s",
					 module, token, key, pin_file);
	elliva_pkcs11_validate_options(buf.data);
	return buf.data;
}

/* ------------------------------------------------------------------------
 * Module, session, key
 * ------------------------------------------------------------------------
 */
static void
p11_check(CK_RV rv, const char *what, const EllivaProvider *prov)
{
	if (rv != CKR_OK)
		ereport(ERROR,
				(errcode(ERRCODE_EXTERNAL_ROUTINE_EXCEPTION),
				 errmsg("PKCS#11 key provider \"%s\": %s failed (CKR 0x%lX)", prov->name, what, rv),
				 rv == CKR_PIN_INCORRECT ? errhint("Check the PIN in pin_file.") : 0));
}

static CK_FUNCTION_LIST *
load_module(const char *path, const EllivaProvider *prov)
{
	CK_C_GetFunctionList getfl;
	CK_FUNCTION_LIST *fl = NULL;
	void	   *dl;
	CK_RV		rv;

	for (int i = 0; i < nmodules; i++)
		if (strcmp(modules[i].path, path) == 0)
			return modules[i].fl;
	if (nmodules >= MAX_MODULES)
		ereport(ERROR,
				(errmsg("too many PKCS#11 modules in one session")));

	dl = dlopen(path, RTLD_NOW | RTLD_LOCAL);
	if (dl == NULL)
		ereport(ERROR,
				(errcode(ERRCODE_UNDEFINED_FILE),
				 errmsg("PKCS#11 key provider \"%s\": could not load module \"%s\": %s",
						prov->name, path, dlerror())));
	getfl = (CK_C_GetFunctionList) dlsym(dl, "C_GetFunctionList");
	if (getfl == NULL || getfl(&fl) != CKR_OK || fl == NULL)
	{
		dlclose(dl);
		ereport(ERROR,
				(errcode(ERRCODE_EXTERNAL_ROUTINE_EXCEPTION),
				 errmsg("PKCS#11 key provider \"%s\": \"%s\" is not a PKCS#11 module", prov->name, path)));
	}
	if (fl->version.major != 2 && fl->version.major != 3)
	{
		dlclose(dl);
		ereport(ERROR,
				(errcode(ERRCODE_EXTERNAL_ROUTINE_EXCEPTION),
				 errmsg("PKCS#11 key provider \"%s\": unsupported Cryptoki version %d.%d",
						prov->name, fl->version.major, fl->version.minor)));
	}
	rv = fl->C_Initialize(NULL);
	if (rv != CKR_OK && rv != CKR_CRYPTOKI_ALREADY_INITIALIZED)
	{
		dlclose(dl);
		p11_check(rv, "C_Initialize", prov);
	}

	strlcpy(modules[nmodules].path, path, MAXPGPATH);
	modules[nmodules].dl = dl;
	modules[nmodules].fl = fl;
	nmodules++;
	return fl;
}

static void
read_pin(const char *path, const EllivaProvider *prov, char *pin, size_t len)
{
	struct stat st;
	FILE	   *f;
	size_t		n;

	if (stat(path, &st) != 0)
		ereport(ERROR,
				(errcode_for_file_access(),
				 errmsg("PKCS#11 key provider \"%s\": could not read pin_file \"%s\": %m",
						prov->name, path)));
	if (st.st_mode & (S_IRWXG | S_IRWXO))
		ereport(ERROR,
				(errcode(ERRCODE_INSUFFICIENT_PRIVILEGE),
				 errmsg("PKCS#11 key provider \"%s\": pin_file \"%s\" is accessible by group or others",
						prov->name, path),
				 errhint("chmod 600 \"%s\"", path)));
	f = AllocateFile(path, "r");
	if (f == NULL)
		ereport(ERROR,
				(errcode_for_file_access(),
				 errmsg("PKCS#11 key provider \"%s\": could not open pin_file \"%s\": %m",
						prov->name, path)));
	n = fread(pin, 1, len - 1, f);
	FreeFile(f);
	pin[n] = '\0';
	while (n > 0 && (pin[n - 1] == '\n' || pin[n - 1] == '\r' || pin[n - 1] == ' '))
		pin[--n] = '\0';
}

static CK_SLOT_ID
find_slot(CK_FUNCTION_LIST *fl, const char *token, const EllivaProvider *prov)
{
	CK_ULONG	count = 0;
	CK_SLOT_ID *slots;
	char		want[CK_TOKEN_INFO_LABEL_LEN + 1];
	size_t		wl;

	if (strncmp(token, "slot:", 5) == 0)
		return (CK_SLOT_ID) strtoul(token + 5, NULL, 10);

	p11_check(fl->C_GetSlotList(1, NULL, &count), "C_GetSlotList", prov);
	if (count == 0)
		ereport(ERROR,
				(errcode(ERRCODE_UNDEFINED_OBJECT),
				 errmsg("PKCS#11 key provider \"%s\": no token present", prov->name)));
	slots = palloc(sizeof(CK_SLOT_ID) * count);
	p11_check(fl->C_GetSlotList(1, slots, &count), "C_GetSlotList", prov);

	/* token labels are blank-padded to 32 bytes */
	memset(want, ' ', CK_TOKEN_INFO_LABEL_LEN);
	wl = Min(strlen(token), (size_t) CK_TOKEN_INFO_LABEL_LEN);
	memcpy(want, token, wl);
	for (CK_ULONG i = 0; i < count; i++)
	{
		unsigned char info[CK_TOKEN_INFO_BUFSIZE];

		memset(info, 0, sizeof(info));
		if (fl->C_GetTokenInfo(slots[i], info) == CKR_OK &&
			memcmp(info, want, CK_TOKEN_INFO_LABEL_LEN) == 0)
		{
			CK_SLOT_ID s = slots[i];

			pfree(slots);
			return s;
		}
	}
	ereport(ERROR,
			(errcode(ERRCODE_UNDEFINED_OBJECT),
			 errmsg("PKCS#11 key provider \"%s\": no token labelled \"%s\"", prov->name, token)));
	return 0;					/* keep compiler quiet */
}

/* Open a logged-in session and find the wrapping key. */
static CK_SESSION_HANDLE
open_session(const EllivaProvider *prov, CK_FUNCTION_LIST **flp, CK_OBJECT_HANDLE *keyp)
{
	P11Options o;
	CK_FUNCTION_LIST *fl;
	CK_SLOT_ID	slot;
	CK_SESSION_HANDLE h = 0;
	char		pin[256];
	CK_RV		rv;
	CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
	CK_OBJECT_HANDLE found[2];
	CK_ULONG	nfound = 0;
	CK_ATTRIBUTE tmpl[2];

	parse_options(prov->options, &o);
	fl = load_module(o.module, prov);
	slot = find_slot(fl, o.token, prov);
	p11_check(fl->C_OpenSession(slot, CKF_SERIAL_SESSION, NULL, NULL, &h), "C_OpenSession", prov);

	PG_TRY();
	{
		read_pin(o.pin_file, prov, pin, sizeof(pin));
		rv = fl->C_Login(h, CKU_USER, (CK_UTF8CHAR *) pin, (CK_ULONG) strlen(pin));
		explicit_bzero(pin, sizeof(pin));
		if (rv != CKR_USER_ALREADY_LOGGED_IN)
			p11_check(rv, "C_Login", prov);

		tmpl[0].type = CKA_CLASS;
		tmpl[0].pValue = &cls;
		tmpl[0].ulValueLen = sizeof(cls);
		tmpl[1].type = CKA_LABEL;
		tmpl[1].pValue = o.key;
		tmpl[1].ulValueLen = strlen(o.key);
		p11_check(fl->C_FindObjectsInit(h, tmpl, 2), "C_FindObjectsInit", prov);
		rv = fl->C_FindObjects(h, found, 2, &nfound);
		fl->C_FindObjectsFinal(h);
		p11_check(rv, "C_FindObjects", prov);
		if (nfound == 0)
			ereport(ERROR,
					(errcode(ERRCODE_UNDEFINED_OBJECT),
					 errmsg("PKCS#11 key provider \"%s\": no secret key labelled \"%s\" on the token",
							prov->name, o.key),
					 errhint("Create an AES-256 key with that label in the HSM (encrypt and decrypt allowed, not extractable).")));
		if (nfound > 1)
			ereport(ERROR,
					(errcode(ERRCODE_DUPLICATE_OBJECT),
					 errmsg("PKCS#11 key provider \"%s\": more than one key labelled \"%s\"",
							prov->name, o.key)));
	}
	PG_CATCH();
	{
		explicit_bzero(pin, sizeof(pin));
		fl->C_CloseSession(h);
		PG_RE_THROW();
	}
	PG_END_TRY();

	*flp = fl;
	*keyp = found[0];
	return h;
}

static void
crypt_once(const EllivaProvider *prov, bool encrypt, const unsigned char *iv,
		   const unsigned char *in, CK_ULONG inlen, unsigned char *out, CK_ULONG *outlen)
{
	CK_FUNCTION_LIST *fl;
	CK_OBJECT_HANDLE key;
	CK_SESSION_HANDLE h = open_session(prov, &fl, &key);
	CK_MECHANISM mech;
	CK_RV		rv;

	mech.mechanism = CKM_AES_CBC_PAD;
	mech.pParameter = (void *) iv;
	mech.ulParameterLen = P11_IV_LEN;

	if (encrypt)
	{
		rv = fl->C_EncryptInit(h, &mech, key);
		if (rv == CKR_OK)
			rv = fl->C_Encrypt(h, (CK_BYTE *) in, inlen, out, outlen);
	}
	else
	{
		rv = fl->C_DecryptInit(h, &mech, key);
		if (rv == CKR_OK)
			rv = fl->C_Decrypt(h, (CK_BYTE *) in, inlen, out, outlen);
	}
	fl->C_CloseSession(h);
	p11_check(rv, encrypt ? "wrapping the key (C_Encrypt)" : "unwrapping the key (C_Decrypt)", prov);
}

/* ------------------------------------------------------------------------
 * Wrapped-key store
 * ------------------------------------------------------------------------
 */
static void
store_path(const EllivaProvider *prov, char *path)
{
	elliva_tde_path(path, MAXPGPATH, "pkcs11_%s.keys", prov->name);
}

static void
to_hex(const unsigned char *in, size_t len, char *out)
{
	for (size_t i = 0; i < len; i++)
		sprintf(out + 2 * i, "%02x", in[i]);
}

static bool
from_hex(const char *hex, unsigned char *out, size_t len)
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

/* Find key_name in the store; optionally collect the whole file. */
static bool
store_lookup(const EllivaProvider *prov, const char *key_name,
			 unsigned char *iv, unsigned char *wrapped, StringInfo all)
{
	char		path[MAXPGPATH];
	char		line[ELLIVA_NAME_MAXLEN + 2 * (P11_IV_LEN + P11_WRAPPED_LEN) + 16];
	FILE	   *f;
	bool		found = false;

	store_path(prov, path);
	f = AllocateFile(path, "r");
	if (f == NULL)
	{
		if (errno == ENOENT)
			return false;
		ereport(ERROR,
				(errcode_for_file_access(),
				 errmsg("could not open \"%s\": %m", path)));
	}
	while (fgets(line, sizeof(line), f) != NULL)
	{
		char	   *f1,
				   *f2;
		size_t		n;

		if (all)
			appendStringInfoString(all, line);
		n = strlen(line);
		while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r'))
			line[--n] = '\0';
		f1 = strchr(line, '\t');
		f2 = f1 ? strchr(f1 + 1, '\t') : NULL;
		if (f2 == NULL)
			continue;
		*f1 = '\0';
		*f2 = '\0';
		if (strcmp(line, key_name) == 0)
		{
			if (!from_hex(f1 + 1, iv, P11_IV_LEN) ||
				!from_hex(f2 + 1, wrapped, P11_WRAPPED_LEN))
				ereport(ERROR,
						(errcode(ERRCODE_DATA_CORRUPTED),
						 errmsg("wrapped key \"%s\" in \"%s\" is malformed", key_name, path)));
			found = true;
		}
	}
	FreeFile(f);
	return found;
}

/* ------------------------------------------------------------------------
 * Provider operations
 * ------------------------------------------------------------------------
 */
bool
elliva_pkcs11_get_key(const EllivaProvider *prov, const char *key_name, unsigned char *key)
{
	unsigned char iv[P11_IV_LEN];
	unsigned char wrapped[P11_WRAPPED_LEN];
	unsigned char out[P11_WRAPPED_LEN];
	CK_ULONG	outlen = sizeof(out);

	if (!store_lookup(prov, key_name, iv, wrapped, NULL))
		return false;
	crypt_once(prov, false, iv, wrapped, P11_WRAPPED_LEN, out, &outlen);
	if (outlen != ELLIVA_PRINCIPAL_KEY_LEN)
	{
		explicit_bzero(out, sizeof(out));
		ereport(ERROR,
				(errcode(ERRCODE_DATA_CORRUPTED),
				 errmsg("PKCS#11 key provider \"%s\": key \"%s\" did not unwrap to 32 bytes",
						prov->name, key_name),
				 errhint("Is \"key\" the same HSM key that wrapped it?")));
	}
	memcpy(key, out, ELLIVA_PRINCIPAL_KEY_LEN);
	explicit_bzero(out, sizeof(out));
	return true;
}

void
elliva_pkcs11_create_key(const EllivaProvider *prov, const char *key_name)
{
	unsigned char key[ELLIVA_PRINCIPAL_KEY_LEN];
	unsigned char iv[P11_IV_LEN];
	unsigned char wrapped[P11_WRAPPED_LEN + 16];
	unsigned char check[P11_WRAPPED_LEN + 16];
	unsigned char dummy_iv[P11_IV_LEN];
	unsigned char dummy[P11_WRAPPED_LEN];
	CK_ULONG	wlen = sizeof(wrapped);
	CK_ULONG	clen = sizeof(check);
	StringInfoData all;
	char		path[MAXPGPATH];
	char		hex[2 * (P11_WRAPPED_LEN + 16) + 1];
	bool		same;

	initStringInfo(&all);
	if (store_lookup(prov, key_name, dummy_iv, dummy, &all))
		ereport(ERROR,
				(errcode(ERRCODE_DUPLICATE_OBJECT),
				 errmsg("key \"%s\" already exists in key provider \"%s\"", key_name, prov->name)));

	elliva_random_bytes(key, sizeof(key));
	elliva_random_bytes(iv, sizeof(iv));
	crypt_once(prov, true, iv, key, sizeof(key), wrapped, &wlen);
	if (wlen != P11_WRAPPED_LEN)
		ereport(ERROR,
				(errcode(ERRCODE_EXTERNAL_ROUTINE_EXCEPTION),
				 errmsg("PKCS#11 key provider \"%s\": unexpected wrapped key length %lu",
						prov->name, wlen)));

	/* prove the HSM can unwrap it before anything depends on it */
	crypt_once(prov, false, iv, wrapped, wlen, check, &clen);
	same = clen == sizeof(key) && memcmp(check, key, sizeof(key)) == 0;
	explicit_bzero(check, sizeof(check));
	explicit_bzero(key, sizeof(key));
	if (!same)
		ereport(ERROR,
				(errcode(ERRCODE_EXTERNAL_ROUTINE_EXCEPTION),
				 errmsg("PKCS#11 key provider \"%s\": wrap/unwrap check failed", prov->name)));

	if (all.len > 0 && all.data[all.len - 1] != '\n')
		appendStringInfoChar(&all, '\n');
	appendStringInfo(&all, "%s\t", key_name);
	to_hex(iv, P11_IV_LEN, hex);
	appendStringInfo(&all, "%s\t", hex);
	to_hex(wrapped, P11_WRAPPED_LEN, hex);
	appendStringInfo(&all, "%s\n", hex);

	elliva_tde_ensure_dir();
	store_path(prov, path);
	elliva_tde_write_file_durable(path, all.data, all.len);
	pfree(all.data);
}
