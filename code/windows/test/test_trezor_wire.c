/*
 * test_trezor_wire.c - ground-truth checks for the Trezor wire codec.
 * Returns non-zero on the first mismatch.
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "putty.h"
#include "ssh.h"

#include "cert_trezor_wire.h"

static int failures = 0;

static void fail(const char *what)
{
    fprintf(stderr, "FAIL: %s\n", what);
    failures++;
}

static int parse_hex(const char *hex, uint8_t *out, size_t outlen)
{
    size_t n = strlen(hex);
    if (n != outlen * 2) return 0;
    for (size_t i = 0; i < outlen; i++) {
        unsigned v;
        if (sscanf(hex + 2 * i, "%2x", &v) != 1) return 0;
        out[i] = (uint8_t)v;
    }
    return 1;
}

static void check_path(void)
{
    uint32_t path[5];
    uint32_t expect[5] = { 2147483661, 2637750992, 2845082444, 3761103859, 4005495825 };
    trezor_identity_path("https://satoshi@bitcoin.org/login", path);
    if (memcmp(path, expect, sizeof(expect)) != 0)
        fail("trezor_identity_path SLIP-0013 example");
}

static void check_parse(void)
{
    trezor_identity id;
    if (!trezor_identity_parse("alice@example.com:22|ed25519", &id) ||
        strcmp(id.user, "alice") || strcmp(id.host, "example.com") ||
        strcmp(id.port, "22") || strcmp(id.curve, "ed25519") ||
        strcmp(id.uri, "ssh://alice@example.com:22"))
        fail("parse alice@example.com:22|ed25519");
    trezor_identity_free(&id);

    if (!trezor_identity_parse("example.com", &id) ||
        id.user || id.port || strcmp(id.host, "example.com") ||
        strcmp(id.curve, "nist256p1") || strcmp(id.uri, "ssh://example.com"))
        fail("parse example.com");
    trezor_identity_free(&id);

    if (trezor_identity_parse("@x", &id)) { trezor_identity_free(&id); fail("parse @x"); }
    if (trezor_identity_parse("", &id)) { trezor_identity_free(&id); fail("parse empty"); }
    if (trezor_identity_parse("a@", &id)) { trezor_identity_free(&id); fail("parse a@"); }
}

static void check_sign_message(void)
{
    trezor_identity id;
    if (!trezor_identity_parse("alice@example.com:22|nist256p1", &id)) {
        fail("parse sign identity");
        return;
    }
    uint8_t challenge[32];
    for (int i = 0; i < 32; i++) challenge[i] = (uint8_t)i;

    strbuf *msg = trezor_msg_sign_identity(&id, make_ptrlen(challenge, 32));
    const char *hex =
        "0a1d0a037373681205616c6963651a0b6578616d706c652e636f6d2202323212"
        "20000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
        "1a0022096e6973743235367031";
    uint8_t expect[78];
    if (!parse_hex(hex, expect, sizeof(expect)) || msg->len != sizeof(expect) ||
        memcmp(msg->s, expect, sizeof(expect)) != 0)
        fail("trezor_msg_sign_identity");

    strbuf *framed = strbuf_new();
    trezor_frame(framed, 53, make_ptrlen(msg->s, msg->len));
    if (framed->len != 128) fail("frame length");
    uint8_t pkt1[64];
    memset(pkt1, 0, sizeof(pkt1));
    pkt1[0] = 0x3f; pkt1[1] = 0x23; pkt1[2] = 0x23;
    pkt1[3] = 0x00; pkt1[4] = 0x35;
    pkt1[5] = 0x00; pkt1[6] = 0x00; pkt1[7] = 0x00; pkt1[8] = 0x4e;
    memcpy(pkt1 + 9, expect, 55);
    if (memcmp(framed->s, pkt1, 64) != 0) fail("frame packet 1");
    uint8_t pkt2[64];
    memset(pkt2, 0, sizeof(pkt2));
    pkt2[0] = 0x3f;
    memcpy(pkt2 + 1, expect + 55, 23);
    if (memcmp(framed->s + 64, pkt2, 64) != 0) fail("frame packet 2");

    trezor_reader *r = trezor_reader_new();
    bool done = false;
    if (!trezor_reader_feed(r, framed->s, &done) || done) fail("feed packet 1");
    if (!trezor_reader_feed(r, framed->s + 64, &done) || !done) fail("feed packet 2");
    ptrlen payload = trezor_reader_payload(r);
    if (trezor_reader_type(r) != 53 || payload.len != sizeof(expect) ||
        memcmp(payload.ptr, expect, sizeof(expect)) != 0)
        fail("reader round trip");
    trezor_reader_free(r);

    uint8_t bad[64];
    memset(bad, 0, sizeof(bad));
    r = trezor_reader_new();
    if (trezor_reader_feed(r, bad, &done)) fail("reject bad header");
    trezor_reader_free(r);

    uint8_t huge[64];
    memset(huge, 0, sizeof(huge));
    huge[0] = '?'; huge[1] = '#'; huge[2] = '#';
    huge[7] = 0x01; huge[8] = 0x11; huge[8] = 0x70; /* 70000 = 0x011170 */
    huge[6] = 0x01; huge[7] = 0x11; huge[8] = 0x70;
    r = trezor_reader_new();
    if (trezor_reader_feed(r, huge, &done)) fail("reject length 70000");
    trezor_reader_free(r);

    strbuf_free(framed);
    strbuf_free(msg);
    trezor_identity_free(&id);
}

static void pb_varint(strbuf *sb, uint64_t v)
{
    do {
        uint8_t b = v & 0x7f;
        v >>= 7;
        if (v) b |= 0x80;
        put_byte(sb, b);
    } while (v);
}

static void check_parsers(void)
{
    /* PublicKey with node fields in non-canonical order plus an unknown. */
    strbuf *node = strbuf_new();
    pb_varint(node, (9 << 3) | 0); pb_varint(node, 1);          /* unknown varint */
    pb_varint(node, (6 << 3) | 2); pb_varint(node, 33);
    for (int i = 0; i < 33; i++) put_byte(node, 0x40 + i);
    strbuf *msg = strbuf_new();
    pb_varint(msg, (1 << 3) | 2); pb_varint(msg, node->len);
    put_data(msg, node->s, node->len);
    ptrlen key;
    if (!trezor_parse_public_key(make_ptrlen(msg->s, msg->len), &key) ||
        key.len != 33 || ((const uint8_t *)key.ptr)[0] != 0x40)
        fail("parse public key");
    strbuf_free(node);
    strbuf_free(msg);

    /* SignedIdentity: signature before public key, plus an unknown field. */
    msg = strbuf_new();
    pb_varint(msg, (7 << 3) | 5); put_uint32(msg, 0);            /* unknown fixed32 */
    pb_varint(msg, (3 << 3) | 2); pb_varint(msg, 65);
    for (int i = 0; i < 65; i++) put_byte(msg, i);
    pb_varint(msg, (2 << 3) | 2); pb_varint(msg, 33);
    for (int i = 0; i < 33; i++) put_byte(msg, 0x10 + i);
    ptrlen sig;
    if (!trezor_parse_signed_identity(make_ptrlen(msg->s, msg->len), &key, &sig) ||
        key.len != 33 || sig.len != 65 || ((const uint8_t *)sig.ptr)[5] != 5)
        fail("parse signed identity");
    strbuf_free(msg);

    msg = strbuf_new();
    pb_varint(msg, (2 << 3) | 2); pb_varint(msg, 7);
    put_data(msg, "refused", 7);
    pb_varint(msg, (1 << 3) | 0); pb_varint(msg, 4);
    unsigned code;
    ptrlen text;
    trezor_parse_failure(make_ptrlen(msg->s, msg->len), &code, &text);
    if (code != 4 || text.len != 7 || memcmp(text.ptr, "refused", 7) != 0)
        fail("parse failure");
    strbuf_free(msg);

    trezor_parse_failure(make_ptrlen("", 0), &code, &text);
    if (code != 0 || text.len != 0) fail("parse empty failure");
}

static void check_decompress(void)
{
    const char *compressed =
        "036B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296";
    const char *expect_y =
        "4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5";
    uint8_t in[33], x[32], y[32], want[32];
    if (!parse_hex(compressed, in, sizeof(in)) || !parse_hex(expect_y, want, sizeof(want)))
        fail("decompress hex");
    else if (!trezor_p256_decompress(in, x, y) || memcmp(x, in + 1, 32) || memcmp(y, want, 32))
        fail("trezor_p256_decompress generator");
}

int main(void)
{
    check_path();
    check_parse();
    check_sign_message();
    check_parsers();
    check_decompress();
    if (failures) {
        fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    printf("ok\n");
    return 0;
}
