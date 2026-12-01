#ifdef PUTTY_CAC

#include <string.h>
#include <stdlib.h>
#include <ctype.h>

#include "putty.h"
#include "ssh.h"
#include "mpint.h"
#include "ecc.h"

#include "cert_trezor_wire.h"

/* ---------------------------------------------------------------- protobuf */

static void pb_varint(strbuf *sb, uint64_t v)
{
    do {
        uint8_t b = v & 0x7f;
        v >>= 7;
        if (v) b |= 0x80;
        put_byte(sb, b);
    } while (v);
}

static void pb_key(strbuf *sb, unsigned field, unsigned wire)
{
    pb_varint(sb, ((uint64_t)field << 3) | wire);
}

static void pb_uint32(strbuf *sb, unsigned field, uint32_t v)
{
    pb_key(sb, field, 0);
    pb_varint(sb, v);
}

static void pb_bytes(strbuf *sb, unsigned field, const void *data, size_t len)
{
    pb_key(sb, field, 2);
    pb_varint(sb, len);
    put_data(sb, data, len);
}

static void pb_string(strbuf *sb, unsigned field, const char *s)
{
    pb_bytes(sb, field, s, strlen(s));
}

typedef struct pb_src {
    const uint8_t *p, *end;
} pb_src;

static bool pb_varint_get(pb_src *s, uint64_t *out)
{
    uint64_t v = 0;
    unsigned shift = 0;
    for (;;) {
        if (s->p >= s->end || shift > 63) return false;
        uint8_t b = *s->p++;
        v |= (uint64_t)(b & 0x7f) << shift;
        if (!(b & 0x80)) break;
        shift += 7;
    }
    *out = v;
    return true;
}

/* Advances past one field. On a length-delimited field, *val points at the
 * raw contents and *vlen is its length; otherwise *val is NULL. */
static bool pb_field(pb_src *s, unsigned *field, ptrlen *val)
{
    uint64_t key;
    if (!pb_varint_get(s, &key)) return false;
    *field = (unsigned)(key >> 3);
    val->ptr = NULL;
    val->len = 0;
    switch (key & 7) {
      case 0:
        return pb_varint_get(s, &(uint64_t){0});
      case 1:
        if ((size_t)(s->end - s->p) < 8) return false;
        s->p += 8;
        return true;
      case 2: {
        uint64_t len;
        if (!pb_varint_get(s, &len)) return false;
        if (len > (uint64_t)(s->end - s->p)) return false;
        val->ptr = s->p;
        val->len = (size_t)len;
        s->p += len;
        return true;
      }
      case 5:
        if ((size_t)(s->end - s->p) < 4) return false;
        s->p += 4;
        return true;
      default:
        return false;
    }
}

/* ---------------------------------------------------------------- identity */

bool trezor_identity_parse(const char *payload, trezor_identity *out)
{
    memset(out, 0, sizeof(*out));
    if (payload == NULL || *payload == '\0') return false;

    const char *bar = strrchr(payload, '|');
    if (bar) {
        if (strcmp(bar + 1, TREZOR_CURVE_ED25519) == 0)
            out->curve = TREZOR_CURVE_ED25519;
        else if (strcmp(bar + 1, TREZOR_CURVE_NISTP256) == 0)
            out->curve = TREZOR_CURVE_NISTP256;
        else
            return false;
    } else {
        bar = payload + strlen(payload);
        out->curve = TREZOR_CURVE_NISTP256;
    }

    const char *at = NULL;
    for (const char *p = payload; p < bar; p++)
        if (*p == '@') at = p;

    const char *colon = NULL;
    for (const char *p = bar; p > payload; p--)
        if (p[-1] == ':') { colon = p - 1; break; }
    if (colon && at && colon < at) colon = NULL;
    if (colon) {
        bool digits = colon + 1 < bar;
        for (const char *p = colon + 1; p < bar; p++)
            if (!isdigit((unsigned char)*p)) { digits = false; break; }
        if (!digits) colon = NULL;
    }

    const char *host = at ? at + 1 : payload;
    const char *hostend = colon ? colon : bar;
    if (host >= hostend) { trezor_identity_free(out); return false; }
    if (at == payload) { trezor_identity_free(out); return false; }

    out->host = dupprintf("%.*s", (int)(hostend - host), host);
    if (at) out->user = dupprintf("%.*s", (int)(at - payload), payload);
    if (colon) out->port = dupprintf("%.*s", (int)(bar - (colon + 1)), colon + 1);

    strbuf *uri = strbuf_new();
    put_datalit(uri, "ssh://");
    if (out->user) { put_dataz(uri, out->user); put_byte(uri, '@'); }
    put_dataz(uri, out->host);
    if (out->port) { put_byte(uri, ':'); put_dataz(uri, out->port); }
    out->uri = strbuf_to_str(uri);
    return true;
}

void trezor_identity_free(trezor_identity *id)
{
    if (!id) return;
    sfree(id->uri);
    sfree(id->user);
    sfree(id->host);
    sfree(id->port);
    memset(id, 0, sizeof(*id));
}

void trezor_identity_path(const char *uri, uint32_t out[5])
{
    /* SLIP-0013: sha256(le32(index=0) || identity)[:16] -> four hardened
     * little-endian u32, under m/13'. */
    uint8_t pre[4] = { 0, 0, 0, 0 };
    uint8_t digest[32];
    ssh_hash *h = ssh_hash_new(&ssh_sha256);
    put_data(h, pre, sizeof(pre));
    put_dataz(h, uri);
    ssh_hash_final(h, digest);

    out[0] = 0x8000000D;
    for (int i = 0; i < 4; i++) {
        const uint8_t *p = digest + 4 * i;
        out[i + 1] = (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
            ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24) | 0x80000000;
    }
    smemclr(digest, sizeof(digest));
}

/* ---------------------------------------------------------------- messages */

strbuf *trezor_msg_get_public_key(const uint32_t path[5], const char *curve)
{
    strbuf *sb = strbuf_new();
    for (int i = 0; i < 5; i++)
        pb_uint32(sb, 1, path[i]);
    pb_string(sb, 2, curve);
    return sb;
}

strbuf *trezor_msg_sign_identity(const trezor_identity *id, ptrlen challenge)
{
    strbuf *ident = strbuf_new();
    pb_string(ident, 1, "ssh");
    if (id->user) pb_string(ident, 2, id->user);
    pb_string(ident, 3, id->host);
    if (id->port) pb_string(ident, 4, id->port);

    strbuf *sb = strbuf_new();
    pb_bytes(sb, 1, ident->s, ident->len);
    strbuf_free(ident);
    pb_bytes(sb, 2, challenge.ptr, challenge.len);
    pb_string(sb, 3, "");
    pb_string(sb, 4, id->curve);
    return sb;
}

strbuf *trezor_msg_passphrase_ack_on_device(void)
{
    strbuf *sb = strbuf_new();
    pb_uint32(sb, 3, 1);
    return sb;
}

/* ---------------------------------------------------------------- framing */

void trezor_frame(strbuf *out, unsigned type, ptrlen payload)
{
    uint8_t pkt[64];
    memset(pkt, 0, sizeof(pkt));
    pkt[0] = '?';
    pkt[1] = '#';
    pkt[2] = '#';
    pkt[3] = (type >> 8) & 0xff;
    pkt[4] = type & 0xff;
    pkt[5] = (payload.len >> 24) & 0xff;
    pkt[6] = (payload.len >> 16) & 0xff;
    pkt[7] = (payload.len >> 8) & 0xff;
    pkt[8] = payload.len & 0xff;

    size_t first = payload.len < 55 ? payload.len : 55;
    memcpy(pkt + 9, payload.ptr, first);
    put_data(out, pkt, 64);

    size_t off = first;
    while (off < payload.len) {
        memset(pkt, 0, sizeof(pkt));
        pkt[0] = '?';
        size_t n = payload.len - off;
        if (n > 63) n = 63;
        memcpy(pkt + 1, (const uint8_t *)payload.ptr + off, n);
        put_data(out, pkt, 64);
        off += n;
    }
}

/* ---------------------------------------------------------------- reader */

struct trezor_reader {
    uint8_t *buf;
    size_t got, need;
    unsigned type;
    bool started;
};

trezor_reader *trezor_reader_new(void)
{
    trezor_reader *r = snew(trezor_reader);
    memset(r, 0, sizeof(*r));
    return r;
}

void trezor_reader_free(trezor_reader *r)
{
    if (!r) return;
    sfree(r->buf);
    sfree(r);
}

bool trezor_reader_feed(trezor_reader *r, const uint8_t pkt[64], bool *done)
{
    *done = false;
    if (!r->started) {
        if (pkt[0] != '?' || pkt[1] != '#' || pkt[2] != '#') return false;
        r->type = ((unsigned)pkt[3] << 8) | pkt[4];
        r->need = ((size_t)pkt[5] << 24) | ((size_t)pkt[6] << 16) |
            ((size_t)pkt[7] << 8) | pkt[8];
        if (r->need > TREZOR_MSG_MAX) return false;
        r->buf = snewn(r->need ? r->need : 1, uint8_t);
        size_t n = r->need < 55 ? r->need : 55;
        memcpy(r->buf, pkt + 9, n);
        r->got = n;
        r->started = true;
    } else {
        if (pkt[0] != '?') return false;
        if (r->got >= r->need) return false;
        size_t n = r->need - r->got;
        if (n > 63) n = 63;
        memcpy(r->buf + r->got, pkt + 1, n);
        r->got += n;
    }
    *done = r->got == r->need;
    return true;
}

unsigned trezor_reader_type(trezor_reader *r) { return r->type; }

ptrlen trezor_reader_payload(trezor_reader *r)
{
    return make_ptrlen(r->buf, r->need);
}

/* ---------------------------------------------------------------- parsers */

bool trezor_parse_public_key(ptrlen msg, ptrlen *pubkey)
{
    pb_src s = { msg.ptr, (const uint8_t *)msg.ptr + msg.len };
    pubkey->ptr = NULL;
    pubkey->len = 0;
    while (s.p < s.end) {
        unsigned field;
        ptrlen val;
        if (!pb_field(&s, &field, &val)) return false;
        if (field != 1 || !val.ptr) continue;
        /* HDNodeType: public_key is field 6. */
        pb_src node = { val.ptr, (const uint8_t *)val.ptr + val.len };
        while (node.p < node.end) {
            unsigned nf;
            ptrlen nv;
            if (!pb_field(&node, &nf, &nv)) return false;
            if (nf == 6 && nv.ptr) *pubkey = nv;
        }
    }
    return pubkey->ptr != NULL;
}

bool trezor_parse_signed_identity(ptrlen msg, ptrlen *pubkey, ptrlen *sig)
{
    pb_src s = { msg.ptr, (const uint8_t *)msg.ptr + msg.len };
    pubkey->ptr = NULL;
    pubkey->len = 0;
    sig->ptr = NULL;
    sig->len = 0;
    while (s.p < s.end) {
        unsigned field;
        ptrlen val;
        if (!pb_field(&s, &field, &val)) return false;
        if (field == 2 && val.ptr) *pubkey = val;
        else if (field == 3 && val.ptr) *sig = val;
    }
    return pubkey->ptr != NULL && sig->ptr != NULL;
}

void trezor_parse_failure(ptrlen msg, unsigned *code, ptrlen *text)
{
    pb_src s = { msg.ptr, (const uint8_t *)msg.ptr + msg.len };
    *code = 0;
    text->ptr = NULL;
    text->len = 0;
    while (s.p < s.end) {
        uint64_t key;
        if (!pb_varint_get(&s, &key)) return;
        switch (key & 7) {
          case 0: {
            uint64_t v;
            if (!pb_varint_get(&s, &v)) return;
            if ((key >> 3) == 1) *code = (unsigned)v;
            break;
          }
          case 2: {
            uint64_t len;
            if (!pb_varint_get(&s, &len) || len > (uint64_t)(s.end - s.p))
                return;
            if ((key >> 3) == 2) {
                text->ptr = s.p;
                text->len = (size_t)len;
            }
            s.p += len;
            break;
          }
          case 1:
            if ((size_t)(s.end - s.p) < 8) return;
            s.p += 8;
            break;
          case 5:
            if ((size_t)(s.end - s.p) < 4) return;
            s.p += 4;
            break;
          default:
            return;
        }
    }
}

/* ---------------------------------------------------------------- p-256 */

bool trezor_p256_decompress(const uint8_t in[33], uint8_t x[32], uint8_t y[32])
{
    if (in[0] != 0x02 && in[0] != 0x03) return false;

    const struct ec_curve *curve = NULL;
    const ssh_keyalg *alg = NULL;
    if (!ec_nist_alg_and_curve_by_bits(256, &curve, &alg)) return false;

    mp_int *mx = mp_from_bytes_be(make_ptrlen(in + 1, 32));
    WeierstrassPoint *P = ecc_weierstrass_point_new_from_x(
        curve->w.wc, mx, in[0] & 1);
    mp_free(mx);
    if (!P) return false;

    mp_int *ax, *ay;
    ecc_weierstrass_get_affine(P, &ax, &ay);
    ecc_weierstrass_point_free(P);
    for (int i = 0; i < 32; i++) {
        x[i] = mp_get_byte(ax, 31 - i);
        y[i] = mp_get_byte(ay, 31 - i);
    }
    mp_free(ax);
    mp_free(ay);
    return true;
}

#endif /* PUTTY_CAC */
