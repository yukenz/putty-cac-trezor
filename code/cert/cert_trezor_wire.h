#pragma once

#ifdef PUTTY_CAC

#include "defs.h"

struct strbuf;

#define TREZOR_MSG_INITIALIZE       0
#define TREZOR_MSG_SUCCESS          2
#define TREZOR_MSG_FAILURE          3
#define TREZOR_MSG_GETPUBLICKEY     11
#define TREZOR_MSG_PUBLICKEY        12
#define TREZOR_MSG_FEATURES         17
#define TREZOR_MSG_PINMATRIXREQUEST 18
#define TREZOR_MSG_CANCEL           20
#define TREZOR_MSG_BUTTONREQUEST    26
#define TREZOR_MSG_BUTTONACK        27
#define TREZOR_MSG_PASSPHRASEREQUEST 41
#define TREZOR_MSG_PASSPHRASEACK    42
#define TREZOR_MSG_SIGNIDENTITY     53
#define TREZOR_MSG_SIGNEDIDENTITY   54

#define TREZOR_FAILURE_ACTIONCANCELLED 4
#define TREZOR_FAILURE_PINCANCELLED    6

#define TREZOR_CURVE_NISTP256 "nist256p1"
#define TREZOR_CURVE_ED25519  "ed25519"

#define TREZOR_MSG_MAX 65536

typedef struct trezor_identity {
    char *uri;                  /* "ssh://[user@]host[:port]" */
    char *user, *host, *port;   /* user/port may be NULL */
    const char *curve;          /* static string */
} trezor_identity;

bool trezor_identity_parse(const char *payload, trezor_identity *out);
void trezor_identity_free(trezor_identity *id);
void trezor_identity_path(const char *uri, uint32_t out[5]);

struct strbuf *trezor_msg_get_public_key(const uint32_t path[5], const char *curve);
struct strbuf *trezor_msg_sign_identity(const trezor_identity *id, ptrlen challenge);
struct strbuf *trezor_msg_passphrase_ack_on_device(void);

void trezor_frame(struct strbuf *out, unsigned type, ptrlen payload);

typedef struct trezor_reader trezor_reader;
trezor_reader *trezor_reader_new(void);
void trezor_reader_free(trezor_reader *r);
bool trezor_reader_feed(trezor_reader *r, const uint8_t pkt[64], bool *done);
unsigned trezor_reader_type(trezor_reader *r);
ptrlen trezor_reader_payload(trezor_reader *r);

bool trezor_parse_public_key(ptrlen msg, ptrlen *pubkey);
bool trezor_parse_signed_identity(ptrlen msg, ptrlen *pubkey, ptrlen *sig);
void trezor_parse_failure(ptrlen msg, unsigned *code, ptrlen *text);
bool trezor_p256_decompress(const uint8_t in[33], uint8_t x[32], uint8_t y[32]);

#endif /* PUTTY_CAC */
