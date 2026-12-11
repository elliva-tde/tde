/*-------------------------------------------------------------------------
 *
 * pkcs11_min.h
 *	  The small part of the PKCS#11 (Cryptoki) v2.40 interface that
 *	  elliva_tde uses, so no vendor header is needed to build. Layouts follow
 *	  the standard for Unix platforms (natural alignment, CK_ULONG =
 *	  unsigned long). The function list keeps the standard order; entries
 *	  elliva_tde never calls are declared as plain pointers.
 *
 * Copyright (c) 2026, Elliva Software Consulting
 * Released under the PostgreSQL Licence; see LICENSE.
 *
 *-------------------------------------------------------------------------
 */
#ifndef PKCS11_MIN_H
#define PKCS11_MIN_H

typedef unsigned char CK_BYTE;
typedef unsigned char CK_BBOOL;
typedef unsigned char CK_UTF8CHAR;
typedef unsigned long CK_ULONG;
typedef CK_ULONG CK_RV;
typedef CK_ULONG CK_FLAGS;
typedef CK_ULONG CK_SLOT_ID;
typedef CK_ULONG CK_SESSION_HANDLE;
typedef CK_ULONG CK_OBJECT_HANDLE;
typedef CK_ULONG CK_ATTRIBUTE_TYPE;
typedef CK_ULONG CK_MECHANISM_TYPE;
typedef CK_ULONG CK_USER_TYPE;
typedef CK_ULONG CK_OBJECT_CLASS;
typedef CK_ULONG CK_KEY_TYPE;

typedef struct CK_VERSION
{
	CK_BYTE		major;
	CK_BYTE		minor;
} CK_VERSION;

typedef struct CK_ATTRIBUTE
{
	CK_ATTRIBUTE_TYPE type;
	void	   *pValue;
	CK_ULONG	ulValueLen;
} CK_ATTRIBUTE;

typedef struct CK_MECHANISM
{
	CK_MECHANISM_TYPE mechanism;
	void	   *pParameter;
	CK_ULONG	ulParameterLen;
} CK_MECHANISM;

/* CK_TOKEN_INFO starts with the 32-byte, blank-padded token label */
#define CK_TOKEN_INFO_LABEL_LEN		32
#define CK_TOKEN_INFO_BUFSIZE		1024	/* larger than the real struct */

#define CKR_OK							0x000UL
#define CKR_PIN_INCORRECT				0x0A0UL
#define CKR_USER_ALREADY_LOGGED_IN		0x100UL
#define CKR_CRYPTOKI_ALREADY_INITIALIZED 0x191UL

#define CKF_RW_SESSION					0x2UL
#define CKF_SERIAL_SESSION				0x4UL
#define CKU_USER						1UL

#define CKA_CLASS						0x000UL
#define CKA_LABEL						0x003UL
#define CKA_KEY_TYPE					0x100UL
#define CKO_SECRET_KEY					0x004UL
#define CKK_AES							0x01FUL
#define CKM_AES_CBC_PAD					0x1085UL

typedef struct CK_FUNCTION_LIST CK_FUNCTION_LIST;

typedef CK_RV (*CK_C_GetFunctionList) (CK_FUNCTION_LIST **ppFunctionList);

struct CK_FUNCTION_LIST
{
	CK_VERSION	version;
	CK_RV		(*C_Initialize) (void *pInitArgs);
	CK_RV		(*C_Finalize) (void *pReserved);
	void	   *C_GetInfo;
	CK_C_GetFunctionList C_GetFunctionList;
	CK_RV		(*C_GetSlotList) (CK_BBOOL tokenPresent, CK_SLOT_ID *pSlotList, CK_ULONG *pulCount);
	void	   *C_GetSlotInfo;
	CK_RV		(*C_GetTokenInfo) (CK_SLOT_ID slotID, void *pInfo);
	void	   *C_GetMechanismList;
	void	   *C_GetMechanismInfo;
	void	   *C_InitToken;
	void	   *C_InitPIN;
	void	   *C_SetPIN;
	CK_RV		(*C_OpenSession) (CK_SLOT_ID slotID, CK_FLAGS flags, void *pApplication,
								  void *Notify, CK_SESSION_HANDLE *phSession);
	CK_RV		(*C_CloseSession) (CK_SESSION_HANDLE hSession);
	void	   *C_CloseAllSessions;
	void	   *C_GetSessionInfo;
	void	   *C_GetOperationState;
	void	   *C_SetOperationState;
	CK_RV		(*C_Login) (CK_SESSION_HANDLE hSession, CK_USER_TYPE userType,
							CK_UTF8CHAR *pPin, CK_ULONG ulPinLen);
	void	   *C_Logout;
	void	   *C_CreateObject;
	void	   *C_CopyObject;
	void	   *C_DestroyObject;
	void	   *C_GetObjectSize;
	void	   *C_GetAttributeValue;
	void	   *C_SetAttributeValue;
	CK_RV		(*C_FindObjectsInit) (CK_SESSION_HANDLE hSession, CK_ATTRIBUTE *pTemplate,
									  CK_ULONG ulCount);
	CK_RV		(*C_FindObjects) (CK_SESSION_HANDLE hSession, CK_OBJECT_HANDLE *phObject,
								  CK_ULONG ulMaxObjectCount, CK_ULONG *pulObjectCount);
	CK_RV		(*C_FindObjectsFinal) (CK_SESSION_HANDLE hSession);
	CK_RV		(*C_EncryptInit) (CK_SESSION_HANDLE hSession, CK_MECHANISM *pMechanism,
								  CK_OBJECT_HANDLE hKey);
	CK_RV		(*C_Encrypt) (CK_SESSION_HANDLE hSession, CK_BYTE *pData, CK_ULONG ulDataLen,
							  CK_BYTE *pEncryptedData, CK_ULONG *pulEncryptedDataLen);
	void	   *C_EncryptUpdate;
	void	   *C_EncryptFinal;
	CK_RV		(*C_DecryptInit) (CK_SESSION_HANDLE hSession, CK_MECHANISM *pMechanism,
								  CK_OBJECT_HANDLE hKey);
	CK_RV		(*C_Decrypt) (CK_SESSION_HANDLE hSession, CK_BYTE *pEncryptedData,
							  CK_ULONG ulEncryptedDataLen, CK_BYTE *pData, CK_ULONG *pulDataLen);
	/* the remaining 33 entries (C_DecryptUpdate ... C_WaitForSlotEvent) are not used */
	void	   *rest[33];
};

#endif							/* PKCS11_MIN_H */
