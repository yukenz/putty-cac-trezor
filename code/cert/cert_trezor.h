#pragma once

#ifdef PUTTY_CAC

#include <windows.h>

#define TREZOR_REG_ROOT    L"Software\\SimonTatham\\PuTTY\\Trezor"
#define TREZOR_REG_PUBKEYS TREZOR_REG_ROOT L"\\PubKeys"

struct ssh2_userkey;

#undef EXTERN
#ifdef DEFINE_VARIABLES
#define EXTERN
#else
#define EXTERN extern
#endif

EXTERN BOOL    cert_trezor_test_hash(LPCSTR szCert, DWORD iHashRequest);
EXTERN BYTE*   cert_trezor_sign(struct ssh2_userkey* userkey, LPCBYTE pData, int iDataLen,
                                int* iSigLen, LPCSTR sHashAlgName);
EXTERN void    cert_trezor_load_cert(LPCSTR szCert, PCERT_CONTEXT* ppCertCtx, HCERTSTORE* phStore);
EXTERN HCERTSTORE cert_trezor_get_cert_store(void);
EXTERN LPSTR   trezor_add_identity(LPCSTR sIdentity);
EXTERN VOID    trezor_clear_keys(void);
EXTERN BOOL    trezor_delete_identity(void);

#endif /* PUTTY_CAC */
