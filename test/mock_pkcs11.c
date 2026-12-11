/*
 * mock_pkcs11.c - a tiny PKCS#11 module for elliva_tde's tests.
 *
 * One slot (id 7) with token "ELLIVA-TEST", user PIN "1234", one AES-256
 * secret key labelled "elliva-wrap" whose value comes from the file named
 * in $MOCK_P11_KEYFILE (64 hex characters). If the file $MOCK_P11_DOWN
 * exists, every call fails with CKR_DEVICE_ERROR (HSM unreachable).
 * Supports CKM_AES_CBC_PAD only.
 *
 * Build: cc -shared -fPIC -I../include -o mock_pkcs11.so mock_pkcs11.c -lcrypto
 * Test-only: never use in production.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <openssl/evp.h>

#include "pkcs11_min.h"

#define CKR_DEVICE_ERROR		0x30UL
#define CKR_ARGUMENTS_BAD		0x7UL
#define CKR_MECHANISM_INVALID	0x70UL
#define CKR_KEY_HANDLE_INVALID	0x60UL
#define CKR_OPERATION_NOT_INITIALIZED 0x91UL
#define CKR_USER_NOT_LOGGED_IN	0x101UL
#define CKR_SLOT_ID_INVALID		0x3UL
#define CKR_ENCRYPTED_DATA_INVALID 0x40UL

#define SLOT	7
#define KEYH	42

static int	logged_in = 0;
static int	op_encrypt = -1;	/* -1 none, 1 encrypt, 0 decrypt */
static unsigned char op_iv[16];
static int	find_pending = 0;

static int
down(void)
{
	const char *d = getenv("MOCK_P11_DOWN");

	return d && access(d, F_OK) == 0;
}

static int
load_key(unsigned char *key)
{
	const char *path = getenv("MOCK_P11_KEYFILE");
	char		hex[65];
	FILE	   *f;

	if (!path || !(f = fopen(path, "r")))
		return 0;
	if (fread(hex, 1, 64, f) != 64)
	{
		fclose(f);
		return 0;
	}
	fclose(f);
	hex[64] = '\0';
	for (int i = 0; i < 32; i++)
	{
		unsigned int b;

		if (sscanf(hex + 2 * i, "%2x", &b) != 1)
			return 0;
		key[i] = (unsigned char) b;
	}
	return 1;
}

static CK_RV
m_init(void *a)
{
	(void) a;
	return down() ? CKR_DEVICE_ERROR : CKR_OK;
}

static CK_RV
m_fin(void *a)
{
	(void) a;
	return CKR_OK;
}

static CK_RV
m_slots(CK_BBOOL present, CK_SLOT_ID *list, CK_ULONG *count)
{
	(void) present;
	if (down())
		return CKR_DEVICE_ERROR;
	if (list)
		list[0] = SLOT;
	*count = 1;
	return CKR_OK;
}

static CK_RV
m_tokeninfo(CK_SLOT_ID slot, void *info)
{
	if (slot != SLOT)
		return CKR_SLOT_ID_INVALID;
	memset(info, ' ', 32);
	memcpy(info, "ELLIVA-TEST", 11);
	return CKR_OK;
}

static CK_RV
m_open(CK_SLOT_ID slot, CK_FLAGS f, void *app, void *notify, CK_SESSION_HANDLE *h)
{
	(void) f;
	(void) app;
	(void) notify;
	if (down())
		return CKR_DEVICE_ERROR;
	if (slot != SLOT)
		return CKR_SLOT_ID_INVALID;
	*h = 1;
	return CKR_OK;
}

static CK_RV
m_close(CK_SESSION_HANDLE h)
{
	(void) h;
	op_encrypt = -1;
	return CKR_OK;
}

static CK_RV
m_login(CK_SESSION_HANDLE h, CK_USER_TYPE u, CK_UTF8CHAR *pin, CK_ULONG len)
{
	(void) h;
	(void) u;
	if (down())
		return CKR_DEVICE_ERROR;
	if (logged_in)
		return CKR_USER_ALREADY_LOGGED_IN;
	if (len != 4 || memcmp(pin, "1234", 4) != 0)
		return CKR_PIN_INCORRECT;
	logged_in = 1;
	return CKR_OK;
}

static CK_RV
m_findinit(CK_SESSION_HANDLE h, CK_ATTRIBUTE *t, CK_ULONG n)
{
	(void) h;
	find_pending = 0;
	if (!logged_in)
		return CKR_USER_NOT_LOGGED_IN;
	for (CK_ULONG i = 0; i < n; i++)
		if (t[i].type == CKA_LABEL)
			find_pending = (t[i].ulValueLen == 11 && memcmp(t[i].pValue, "elliva-wrap", 11) == 0);
	return CKR_OK;
}

static CK_RV
m_find(CK_SESSION_HANDLE h, CK_OBJECT_HANDLE *o, CK_ULONG max, CK_ULONG *count)
{
	(void) h;
	*count = 0;
	if (find_pending && max > 0)
	{
		o[0] = KEYH;
		*count = 1;
		find_pending = 0;
	}
	return CKR_OK;
}

static CK_RV
m_findfinal(CK_SESSION_HANDLE h)
{
	(void) h;
	find_pending = 0;
	return CKR_OK;
}

static CK_RV
crypt_init(CK_MECHANISM *m, CK_OBJECT_HANDLE k, int enc)
{
	if (down())
		return CKR_DEVICE_ERROR;
	if (!logged_in)
		return CKR_USER_NOT_LOGGED_IN;
	if (m->mechanism != CKM_AES_CBC_PAD || m->ulParameterLen != 16)
		return CKR_MECHANISM_INVALID;
	if (k != KEYH)
		return CKR_KEY_HANDLE_INVALID;
	memcpy(op_iv, m->pParameter, 16);
	op_encrypt = enc;
	return CKR_OK;
}

static CK_RV
m_encinit(CK_SESSION_HANDLE h, CK_MECHANISM *m, CK_OBJECT_HANDLE k)
{
	(void) h;
	return crypt_init(m, k, 1);
}

static CK_RV
m_decinit(CK_SESSION_HANDLE h, CK_MECHANISM *m, CK_OBJECT_HANDLE k)
{
	(void) h;
	return crypt_init(m, k, 0);
}

static CK_RV
do_crypt(int enc, CK_BYTE *in, CK_ULONG inlen, CK_BYTE *out, CK_ULONG *outlen)
{
	unsigned char key[32];
	unsigned char tmp[4096 + 32];
	EVP_CIPHER_CTX *c;
	int			n1 = 0,
				n2 = 0,
				ok;

	if (op_encrypt != enc)
		return CKR_OPERATION_NOT_INITIALIZED;
	op_encrypt = -1;
	if (inlen > 4096)
		return CKR_ARGUMENTS_BAD;
	if (!load_key(key))
		return CKR_DEVICE_ERROR;
	c = EVP_CIPHER_CTX_new();
	ok = EVP_CipherInit_ex(c, EVP_aes_256_cbc(), NULL, key, op_iv, enc) &&
		EVP_CipherUpdate(c, tmp, &n1, in, (int) inlen) &&
		EVP_CipherFinal_ex(c, tmp + n1, &n2);
	EVP_CIPHER_CTX_free(c);
	if (!ok)
		return CKR_ENCRYPTED_DATA_INVALID;
	if (*outlen < (CK_ULONG) (n1 + n2))
		return CKR_ARGUMENTS_BAD;
	memcpy(out, tmp, n1 + n2);
	*outlen = (CK_ULONG) (n1 + n2);
	return CKR_OK;
}

static CK_RV
m_enc(CK_SESSION_HANDLE h, CK_BYTE *in, CK_ULONG inlen, CK_BYTE *out, CK_ULONG *outlen)
{
	(void) h;
	return do_crypt(1, in, inlen, out, outlen);
}

static CK_RV
m_dec(CK_SESSION_HANDLE h, CK_BYTE *in, CK_ULONG inlen, CK_BYTE *out, CK_ULONG *outlen)
{
	(void) h;
	return do_crypt(0, in, inlen, out, outlen);
}

CK_RV		C_GetFunctionList(CK_FUNCTION_LIST **pp);

static CK_FUNCTION_LIST fl = {
	.version = {2, 40},
	.C_Initialize = m_init,
	.C_Finalize = m_fin,
	.C_GetFunctionList = C_GetFunctionList,
	.C_GetSlotList = m_slots,
	.C_GetTokenInfo = m_tokeninfo,
	.C_OpenSession = m_open,
	.C_CloseSession = m_close,
	.C_Login = m_login,
	.C_FindObjectsInit = m_findinit,
	.C_FindObjects = m_find,
	.C_FindObjectsFinal = m_findfinal,
	.C_EncryptInit = m_encinit,
	.C_Encrypt = m_enc,
	.C_DecryptInit = m_decinit,
	.C_Decrypt = m_dec,
};

CK_RV
C_GetFunctionList(CK_FUNCTION_LIST **pp)
{
	*pp = &fl;
	return CKR_OK;
}
