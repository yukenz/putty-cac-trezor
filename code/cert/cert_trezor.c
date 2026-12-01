#ifdef PUTTY_CAC

#include <winsock2.h>
#include <windows.h>
#include <setupapi.h>
#include <winusb.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <stdio.h>

#include "putty.h"
#include "ssh.h"
#include "mpint.h"
#include "ecc.h"

#define DEFINE_VARIABLES
#include "cert_trezor.h"
#undef DEFINE_VARIABLES

#include "cert_common.h"
#include "cert_fido.h"
#include "cert_trezor_wire.h"

#pragma comment(lib, "setupapi.lib")
#pragma comment(lib, "winusb.lib")

#define TREZOR_PKT 64
#define TREZOR_DEADLINE_MS 120000
#define TREZOR_PIPE_TIMEOUT_MS 300

static const GUID GUID_TREZOR =
    { 0xc6c374a6, 0x2285, 0x4cb8, { 0xab, 0x43, 0x17, 0x64, 0x7c, 0xea, 0x50, 0x3d } };

/* ---------------------------------------------------------------- errors */

static void trezor_error(LPCWSTR text)
{
    MessageBoxW(NULL, text, L"Trezor", MB_SYSTEMMODAL | MB_ICONERROR | MB_OK);
}

static void trezor_error_failure(unsigned code, ptrlen text)
{
    if (code == TREZOR_FAILURE_ACTIONCANCELLED || code == TREZOR_FAILURE_PINCANCELLED)
        return;
    WCHAR msg[512];
    char plain[256];
    size_t n = text.len < sizeof(plain) - 1 ? text.len : sizeof(plain) - 1;
    memcpy(plain, text.ptr ? text.ptr : "", n);
    plain[n] = '\0';
    _snwprintf(msg, _countof(msg), L"Trezor error: %hs", plain);
    trezor_error(msg);
}

/* ---------------------------------------------------------------- device */

typedef struct trezor_dev {
    HANDLE file;
    WINUSB_INTERFACE_HANDLE usb;
    DWORD deadline;
} trezor_dev;

static void trezor_dev_close(trezor_dev *dev)
{
    if (dev->usb) WinUsb_Free(dev->usb);
    if (dev->file != INVALID_HANDLE_VALUE) CloseHandle(dev->file);
    dev->usb = NULL;
    dev->file = INVALID_HANDLE_VALUE;
}

static bool trezor_write(trezor_dev *dev, const void *data, size_t len)
{
    const uint8_t *p = data;
    while (len) {
        ULONG wrote = 0;
        OVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (!ov.hEvent) return false;
        BOOL ok = WinUsb_WritePipe(dev->usb, 0x01, (PUCHAR)p,
            len > TREZOR_PKT ? TREZOR_PKT : (ULONG)len, &wrote, &ov);
        if (!ok && GetLastError() == ERROR_IO_PENDING)
            ok = GetOverlappedResult(dev->file, &ov, &wrote, TRUE);
        CloseHandle(ov.hEvent);
        if (!ok || wrote == 0) return false;
        p += wrote;
        len -= wrote;
    }
    return true;
}

static bool trezor_read(trezor_dev *dev, uint8_t pkt[TREZOR_PKT])
{
    for (;;) {
        if ((int)(GetTickCount() - dev->deadline) >= 0) return false;
        ULONG got = 0;
        OVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (!ov.hEvent) return false;
        BOOL ok = WinUsb_ReadPipe(dev->usb, 0x81, pkt, TREZOR_PKT, &got, &ov);
        DWORD err = ok ? ERROR_SUCCESS : GetLastError();
        if (!ok && err == ERROR_IO_PENDING) {
            DWORD wait = WaitForSingleObject(ov.hEvent, TREZOR_PIPE_TIMEOUT_MS);
            if (wait == WAIT_OBJECT_0)
                ok = GetOverlappedResult(dev->file, &ov, &got, FALSE);
            else {
                WinUsb_AbortPipe(dev->usb, 0x81);
                GetOverlappedResult(dev->file, &ov, &got, TRUE);
                CloseHandle(ov.hEvent);
                continue;
            }
        }
        CloseHandle(ov.hEvent);
        if (ok && got == TREZOR_PKT) return true;
        if (!ok && (err == ERROR_SEM_TIMEOUT || err == ERROR_OPERATION_ABORTED))
            continue;
        return false;
    }
}

static void trezor_drain(trezor_dev *dev)
{
    uint8_t pkt[TREZOR_PKT];
    for (;;) {
        ULONG got = 0;
        OVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (!ov.hEvent) return;
        BOOL ok = WinUsb_ReadPipe(dev->usb, 0x81, pkt, TREZOR_PKT, &got, &ov);
        DWORD err = ok ? ERROR_SUCCESS : GetLastError();
        if (!ok && err == ERROR_IO_PENDING) {
            if (WaitForSingleObject(ov.hEvent, TREZOR_PIPE_TIMEOUT_MS) != WAIT_OBJECT_0) {
                WinUsb_AbortPipe(dev->usb, 0x81);
                GetOverlappedResult(dev->file, &ov, &got, TRUE);
                CloseHandle(ov.hEvent);
                return;
            }
            ok = GetOverlappedResult(dev->file, &ov, &got, FALSE);
        }
        CloseHandle(ov.hEvent);
        if (!ok || got == 0) return;
    }
}

/* Sends one request and returns the expected reply payload (strbuf, caller
 * frees) or NULL. Button and passphrase prompts are answered on the device. */
static strbuf *trezor_call(trezor_dev *dev, unsigned type, ptrlen payload, unsigned expect)
{
    strbuf *frame = strbuf_new();
    trezor_frame(frame, type, payload);
    bool sent = trezor_write(dev, frame->s, frame->len);
    strbuf_free(frame);
    if (!sent) return NULL;

    trezor_reader *reader = trezor_reader_new();
    strbuf *reply = NULL;
    uint8_t pkt[TREZOR_PKT];
    while (trezor_read(dev, pkt)) {
        bool done = false;
        if (!trezor_reader_feed(reader, pkt, &done)) break;
        if (!done) continue;

        unsigned got = trezor_reader_type(reader);
        ptrlen body = trezor_reader_payload(reader);
        if (got == TREZOR_MSG_BUTTONREQUEST) {
            trezor_reader_free(reader);
            reader = trezor_reader_new();
            strbuf *ack = strbuf_new();
            trezor_frame(ack, TREZOR_MSG_BUTTONACK, make_ptrlen("", 0));
            bool ok = trezor_write(dev, ack->s, ack->len);
            strbuf_free(ack);
            if (!ok) break;
            continue;
        }
        if (got == TREZOR_MSG_PASSPHRASEREQUEST) {
            trezor_reader_free(reader);
            reader = trezor_reader_new();
            strbuf *ack = trezor_msg_passphrase_ack_on_device();
            strbuf *framed = strbuf_new();
            trezor_frame(framed, TREZOR_MSG_PASSPHRASEACK,
                make_ptrlen(ack->s, ack->len));
            strbuf_free(ack);
            bool ok = trezor_write(dev, framed->s, framed->len);
            strbuf_free(framed);
            if (!ok) break;
            continue;
        }
        if (got == TREZOR_MSG_PINMATRIXREQUEST) {
            strbuf *cancel = strbuf_new();
            trezor_frame(cancel, TREZOR_MSG_CANCEL, make_ptrlen("", 0));
            trezor_write(dev, cancel->s, cancel->len);
            strbuf_free(cancel);
            trezor_error(L"This Trezor asks for PIN entry on the computer (Trezor One), which is not supported.");
            break;
        }
        if (got == TREZOR_MSG_FAILURE) {
            unsigned code;
            ptrlen text;
            trezor_parse_failure(body, &code, &text);
            trezor_error_failure(code, text);
            break;
        }
        if (got == expect) {
            reply = strbuf_new();
            put_datapl(reply, body);
            break;
        }
        char note[64];
        sprintf(note, "unexpected message %u", got);
        trezor_error_failure(0, make_ptrlen(note, strlen(note)));
        break;
    }
    trezor_reader_free(reader);
    return reply;
}

static bool trezor_dev_open(trezor_dev *dev)
{
    dev->file = INVALID_HANDLE_VALUE;
    dev->usb = NULL;

    HDEVINFO set = SetupDiGetClassDevsW(&GUID_TREZOR, NULL, NULL,
        DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
    if (set == INVALID_HANDLE_VALUE) {
        trezor_error(L"No Trezor (Model T / Safe 3 / Safe 5) was found. Connect the device and unlock it.");
        return false;
    }

    WCHAR path[1024] = L"";
    SP_DEVICE_INTERFACE_DATA iface;
    iface.cbSize = sizeof(iface);
    for (DWORD i = 0; SetupDiEnumDeviceInterfaces(set, NULL, &GUID_TREZOR, i, &iface); i++) {
        DWORD need = 0;
        SetupDiGetDeviceInterfaceDetailW(set, &iface, NULL, 0, &need, NULL);
        SP_DEVICE_INTERFACE_DETAIL_DATA_W *detail = malloc(need ? need : 1);
        if (!detail) continue;
        detail->cbSize = sizeof(*detail);
        if (SetupDiGetDeviceInterfaceDetailW(set, &iface, detail, need, NULL, NULL)) {
            WCHAR lower[1024];
            wcsncpy(lower, detail->DevicePath, _countof(lower) - 1);
            lower[_countof(lower) - 1] = 0;
            _wcslwr(lower);
            if (wcsstr(lower, L"vid_1209&pid_53c1")) {
                wcsncpy(path, detail->DevicePath, _countof(path) - 1);
                path[_countof(path) - 1] = 0;
                free(detail);
                break;
            }
        }
        free(detail);
    }
    SetupDiDestroyDeviceInfoList(set);
    if (!path[0]) {
        trezor_error(L"No Trezor (Model T / Safe 3 / Safe 5) was found. Connect the device and unlock it.");
        return false;
    }

    dev->file = CreateFileW(path, GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED, NULL);
    if (dev->file == INVALID_HANDLE_VALUE || !WinUsb_Initialize(dev->file, &dev->usb)) {
        trezor_error(L"The Trezor is in use by another program. Close Trezor Suite / Trezor Bridge and try again.");
        trezor_dev_close(dev);
        return false;
    }
    ULONG timeout = TREZOR_PIPE_TIMEOUT_MS;
    WinUsb_SetPipePolicy(dev->usb, 0x81, PIPE_TRANSFER_TIMEOUT, sizeof(timeout), &timeout);

    dev->deadline = GetTickCount() + TREZOR_DEADLINE_MS;
    trezor_drain(dev);

    strbuf *features = trezor_call(dev, TREZOR_MSG_INITIALIZE,
        make_ptrlen("", 0), TREZOR_MSG_FEATURES);
    if (!features) {
        trezor_dev_close(dev);
        return false;
    }
    strbuf_free(features);
    return true;
}

/* ---------------------------------------------------------------- cache */

static bool trezor_cache_read(LPCWSTR name, uint8_t out[33])
{
    DWORD len = 33;
    return RegGetValueW(HKEY_CURRENT_USER, TREZOR_REG_PUBKEYS, name,
        RRF_RT_REG_BINARY, NULL, out, &len) == ERROR_SUCCESS && len == 33;
}

static void trezor_cache_write(LPCWSTR name, const uint8_t key[33])
{
    HKEY key_handle;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, TREZOR_REG_PUBKEYS, 0, NULL, 0,
            KEY_SET_VALUE, NULL, &key_handle, NULL) != ERROR_SUCCESS)
        return;
    RegSetValueExW(key_handle, name, 0, REG_BINARY, key, 33);
    RegCloseKey(key_handle);
}

static void trezor_cache_delete(LPCWSTR name)
{
    HKEY key_handle;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, TREZOR_REG_PUBKEYS, 0,
            KEY_SET_VALUE, &key_handle) != ERROR_SUCCESS)
        return;
    RegDeleteValueW(key_handle, name);
    RegCloseKey(key_handle);
}

/* ---------------------------------------------------------------- queries */

typedef struct trezor_job {
    trezor_identity id;
    ptrlen challenge;          /* sign only */
    uint8_t pubkey[33];
    uint8_t sig[64];
    bool sign;
    bool ok;
} trezor_job;

static bool trezor_pubkey_ok(const trezor_identity *id, ptrlen key)
{
    if (key.len != 33) return false;
    const uint8_t *b = key.ptr;
    if (strcmp(id->curve, TREZOR_CURVE_ED25519) == 0) return b[0] == 0x00;
    return b[0] == 0x02 || b[0] == 0x03;
}

static DWORD WINAPI trezor_job_thread(LPVOID param)
{
    trezor_job *job = param;
    trezor_dev dev;
    if (!trezor_dev_open(&dev)) return 1;

    uint32_t path[5];
    trezor_identity_path(job->id.uri, path);
    bool ok = false;

    if (!job->sign) {
        strbuf *req = trezor_msg_get_public_key(path, job->id.curve);
        strbuf *reply = trezor_call(&dev, TREZOR_MSG_GETPUBLICKEY,
            make_ptrlen(req->s, req->len), TREZOR_MSG_PUBLICKEY);
        strbuf_free(req);
        if (reply) {
            ptrlen key;
            if (trezor_parse_public_key(make_ptrlen(reply->s, reply->len), &key) &&
                trezor_pubkey_ok(&job->id, key)) {
                memcpy(job->pubkey, key.ptr, 33);
                ok = true;
            }
            strbuf_free(reply);
        }
    } else {
        strbuf *req = trezor_msg_sign_identity(&job->id, job->challenge);
        strbuf *reply = trezor_call(&dev, TREZOR_MSG_SIGNIDENTITY,
            make_ptrlen(req->s, req->len), TREZOR_MSG_SIGNEDIDENTITY);
        strbuf_free(req);
        if (reply) {
            ptrlen key, sig;
            if (trezor_parse_signed_identity(make_ptrlen(reply->s, reply->len), &key, &sig) &&
                trezor_pubkey_ok(&job->id, key) && sig.len == 65 &&
                ((const uint8_t *)sig.ptr)[0] == 0x00) {
                memcpy(job->pubkey, key.ptr, 33);
                memcpy(job->sig, (const uint8_t *)sig.ptr + 1, 64);
                ok = true;
            }
            strbuf_free(reply);
        }
    }

    if (!ok) {
        /* The deadline elapsed with no mapped failure: tell the device. */
        strbuf *cancel = strbuf_new();
        trezor_frame(cancel, TREZOR_MSG_CANCEL, make_ptrlen("", 0));
        trezor_write(&dev, cancel->s, cancel->len);
        strbuf_free(cancel);
    }
    trezor_dev_close(&dev);
    job->ok = ok;
    return ok ? 0 : 1;
}

static bool trezor_run(trezor_job *job)
{
    HANDLE thread = CreateThread(NULL, 0, trezor_job_thread, job, 0, NULL);
    if (!thread) return false;
    cert_wait_for_thread(thread);
    return job->ok;
}

/* ---------------------------------------------------------------- certs */

static bool trezor_payload_wide(LPCSTR payload, LPWSTR out, size_t out_cch)
{
    return MultiByteToWideChar(CP_UTF8, 0, payload, -1, out, (int)out_cch) > 0;
}

/* Builds the synthetic certificate for a cached 33-byte device key. */
static BOOL trezor_cert_from_key(const trezor_identity *id, const uint8_t key[33],
    LPCWSTR payload_w, PCERT_CONTEXT *out)
{
    uint8_t blob[sizeof(BCRYPT_ECCKEY_BLOB) + 64];
    BCRYPT_ECCKEY_BLOB *hdr = (BCRYPT_ECCKEY_BLOB *)blob;
    hdr->cbKey = 32;

    if (strcmp(id->curve, TREZOR_CURVE_ED25519) == 0) {
        /* Same container as FIDO: one Edwards point, padded to two
         * coordinates because NCryptImportKey reads cbKey*2 bytes. */
        hdr->dwMagic = BCRYPT_ECDSA_PUBLIC_GENERIC_MAGIC;
        memcpy(blob + sizeof(*hdr), key + 1, 32);
        memset(blob + sizeof(*hdr) + 32, 0, 32);
        if (!cert_fido_get_cert(hdr, sizeof(*hdr) + 32, L"CN=PuTTY Trezor",
                (LPWSTR)payload_w, out))
            return FALSE;
        return TRUE;
    }

    uint8_t x[32], y[32];
    if (!trezor_p256_decompress(key, x, y)) return FALSE;
    hdr->dwMagic = BCRYPT_ECDSA_PUBLIC_P256_MAGIC;
    memcpy(blob + sizeof(*hdr), x, 32);
    memcpy(blob + sizeof(*hdr) + 32, y, 32);
    return cert_fido_get_cert(hdr, sizeof(blob), L"CN=PuTTY Trezor",
        (LPWSTR)payload_w, out);
}

BOOL cert_trezor_test_hash(LPCSTR szCert, DWORD iHashRequest)
{
    (void)szCert;
    (void)iHashRequest;
    return TRUE;
}

void cert_trezor_load_cert(LPCSTR szCert, PCERT_CONTEXT *ppCertCtx, HCERTSTORE *phStore)
{
    *ppCertCtx = NULL;
    *phStore = NULL;

    trezor_identity id;
    if (!trezor_identity_parse(IDEN_SPLIT(szCert), &id)) return;

    WCHAR name[256];
    if (!trezor_payload_wide(IDEN_SPLIT(szCert), name, _countof(name))) {
        trezor_identity_free(&id);
        return;
    }

    uint8_t key[33];
    DWORD len = sizeof(key);
    LSTATUS status = RegGetValueW(HKEY_CURRENT_USER, TREZOR_REG_PUBKEYS, name,
        RRF_RT_REG_BINARY, NULL, key, &len);
    if (status == ERROR_FILE_NOT_FOUND || len != sizeof(key)) {
        trezor_job job;
        memset(&job, 0, sizeof(job));
        job.id = id;
        if (!trezor_run(&job)) { trezor_identity_free(&id); return; }
        memcpy(key, job.pubkey, sizeof(key));
        trezor_cache_write(name, key);
    } else if (status != ERROR_SUCCESS) {
        trezor_identity_free(&id);
        return;
    }

    trezor_cert_from_key(&id, key, name, ppCertCtx);
    trezor_identity_free(&id);
}

HCERTSTORE cert_trezor_get_cert_store(void)
{
    HCERTSTORE store = CertOpenStore(CERT_STORE_PROV_MEMORY,
        X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CERT_STORE_CREATE_NEW_FLAG, NULL);
    if (!store) return NULL;

    HKEY key;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, TREZOR_REG_PUBKEYS, 0, KEY_READ, &key) != ERROR_SUCCESS)
        return store;

    WCHAR name[256];
    for (DWORD i = 0; ; i++) {
        DWORD name_cch = _countof(name);
        uint8_t value[33];
        DWORD value_len = sizeof(value);
        LSTATUS status = RegEnumValueW(key, i, name, &name_cch,
            NULL, NULL, value, &value_len);
        if (status == ERROR_MORE_DATA) continue;
        if (status != ERROR_SUCCESS) break;
        if (value_len != sizeof(value)) continue;

        char payload[256];
        if (WideCharToMultiByte(CP_UTF8, 0, name, -1, payload, sizeof(payload), NULL, NULL) == 0)
            continue;
        trezor_identity id;
        if (!trezor_identity_parse(payload, &id)) continue;

        PCERT_CONTEXT cert = NULL;
        if (trezor_cert_from_key(&id, value, name, &cert)) {
            CertAddCertificateContextToStore(store, cert, CERT_STORE_ADD_ALWAYS, NULL);
            CertFreeCertificateContext(cert);
        }
        trezor_identity_free(&id);
    }
    RegCloseKey(key);
    return store;
}

BYTE *cert_trezor_sign(struct ssh2_userkey *userkey, LPCBYTE pData, int iDataLen,
    int *iSigLen, LPCSTR sHashAlgName)
{
    *iSigLen = 0;
    trezor_identity id;
    if (!trezor_identity_parse(IDEN_SPLIT(userkey->comment), &id)) return NULL;

    bool curve_ok = (strcmp(id.curve, TREZOR_CURVE_NISTP256) == 0 &&
            strcmp(sHashAlgName, "ecdsa-sha2-nistp256") == 0) ||
        (strcmp(id.curve, TREZOR_CURVE_ED25519) == 0 &&
            strcmp(sHashAlgName, "ssh-ed25519") == 0);
    if (!curve_ok) { trezor_identity_free(&id); return NULL; }

    WCHAR name[256];
    if (!trezor_payload_wide(IDEN_SPLIT(userkey->comment), name, _countof(name))) {
        trezor_identity_free(&id);
        return NULL;
    }

    trezor_job job;
    memset(&job, 0, sizeof(job));
    job.id = id;
    job.sign = true;
    job.challenge = make_ptrlen(pData, iDataLen);
    if (!trezor_run(&job)) { trezor_identity_free(&id); return NULL; }

    uint8_t cached[33];
    if (!trezor_cache_read(name, cached) || memcmp(cached, job.pubkey, 33) != 0) {
        trezor_cache_delete(name);
        trezor_error(L"The Trezor returned a different key than the cached one (different seed or passphrase). The cache entry was removed.");
        trezor_identity_free(&id);
        return NULL;
    }

    BYTE *sig = snewn(64, BYTE);
    memcpy(sig, job.sig, 64);
    *iSigLen = 64;
    trezor_identity_free(&id);
    return sig;
}

LPSTR trezor_add_identity(LPCSTR sIdentity)
{
    trezor_identity id;
    if (!trezor_identity_parse(sIdentity, &id)) {
        trezor_error(L"Identity must look like user@host[:port][|nist256p1|ed25519].");
        return NULL;
    }

    WCHAR name[256];
    if (!trezor_payload_wide(sIdentity, name, _countof(name))) {
        trezor_identity_free(&id);
        return NULL;
    }

    trezor_job job;
    memset(&job, 0, sizeof(job));
    job.id = id;
    if (!trezor_run(&job)) { trezor_identity_free(&id); return NULL; }
    trezor_cache_write(name, job.pubkey);
    trezor_identity_free(&id);
    return dupcat(IDEN_TREZOR, sIdentity);
}

VOID trezor_clear_keys(void)
{
    RegDeleteTreeW(HKEY_CURRENT_USER, TREZOR_REG_PUBKEYS);
}

BOOL trezor_delete_identity(void)
{
    PCCERT_CONTEXT cert = cert_select_certificate(IDEN_TREZOR, FALSE,
        L"Select a saved Trezor identity to remove.");
    if (!cert) return FALSE;

    /* The friendly name holds the registry value name verbatim. */
    WCHAR name[256];
    DWORD size = sizeof(name);
    BOOL have = CertGetCertificateContextProperty(cert, CERT_FRIENDLY_NAME_PROP_ID, name, &size);
    CertFreeCertificateContext(cert);
    if (!have) {
        trezor_error(L"The selected identity has no usable name.");
        return FALSE;
    }

    WCHAR prompt[400];
    _snwprintf(prompt, _countof(prompt),
        L"Remove \"%ls\" from the saved Trezor identities? "
        L"The key itself stays on the device and can be added again.", name);
    prompt[_countof(prompt) - 1] = L'\0';
    if (MessageBoxW(GetForegroundWindow(), prompt, L"Trezor Identity Delete",
            MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2) != IDYES)
        return FALSE;

    HKEY key;
    LSTATUS status = RegOpenKeyExW(HKEY_CURRENT_USER, TREZOR_REG_PUBKEYS, 0, KEY_SET_VALUE, &key);
    if (status == ERROR_SUCCESS) {
        status = RegDeleteValueW(key, name);
        RegCloseKey(key);
    }
    if (status != ERROR_SUCCESS) {
        trezor_error(L"The selected identity could not be removed from the cache.");
        return FALSE;
    }
    return TRUE;
}

#endif /* PUTTY_CAC */
