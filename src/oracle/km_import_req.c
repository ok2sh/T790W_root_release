#include <string.h>

#include "km_import_req.h"
#include "km_test_key.h"

struct der {
    uint8_t *p;
    size_t len, cap;
    int err;
};

static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 |
           (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static void put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static void put(struct der *d, const void *src, size_t n)
{
    if (d->err || n > d->cap - d->len) {
        d->err = 1;
        return;
    }
    memcpy(d->p + d->len, src, n);
    d->len += n;
}

static void put_hdr(struct der *d, uint8_t tag, size_t n)
{
    uint8_t h[4];
    size_t k = 0;

    h[k++] = tag;
    if (n < 0x80) {
        h[k++] = (uint8_t)n;
    } else if (n < 0x100) {
        h[k++] = 0x81;
        h[k++] = (uint8_t)n;
    } else if (n < 0x10000) {
        h[k++] = 0x82;
        h[k++] = (uint8_t)(n >> 8);
        h[k++] = (uint8_t)n;
    } else {
        d->err = 1;
        return;
    }
    put(d, h, k);
}

static void put_uint(struct der *d, const uint8_t *v, size_t n)
{
    while (n > 1 && v[0] == 0) {
        v++;
        n--;
    }
    int pad = (v[0] & 0x80) != 0;
    put_hdr(d, 0x02, n + (size_t)pad);
    if (pad) put(d, "\0", 1);
    put(d, v, n);
}

static void put_wrapped(struct der *d, uint8_t tag, const struct der *inner)
{
    put_hdr(d, tag, inner->len);
    put(d, inner->p, inner->len);
}

int km_oracle_cmd_allowed(uint32_t cmd)
{
    return cmd == KM_CMD_GET_VERSION || cmd == KM_CMD_IMPORT_KEY;
}

int km_oracle_spec_valid(const struct km_oracle_spec *spec)
{
    if (!spec) return 0;
    if (spec->mode == KM_ORACLE_CONTROL || spec->mode == KM_ORACLE_MISMATCH)
        return spec->target == 0 && spec->known_len == 0;
    if (spec->mode != KM_ORACLE_PROBE) return 0;
    if (spec->target < KM_ORACLE_FIRST_TARGET ||
        spec->target > KM_ORACLE_LAST_TARGET) return 0;
    return spec->known_len == spec->target - KM_ORACLE_FIRST_TARGET;
}

size_t km_oracle_e_len(const struct km_oracle_spec *spec)
{
    if (!km_oracle_spec_valid(spec)) return 0;
    return spec->mode == KM_ORACLE_PROBE ? spec->known_len + 6 : 5;
}

size_t km_oracle_expected_total(size_t e_len)
{
    if (e_len < 5 || e_len > KM_ORACLE_MAX_E_LEN) return 0;
    return 0x20 + 0x1a7 + 0x40 + 576 + e_len;
}

size_t km_oracle_build_import_req(uint8_t *buf, size_t cap,
                                  const struct km_oracle_spec *spec)
{
    static const uint8_t exponent[5] = { 0x01, 0x00, 0x00, 0x00, 0x01 };
    static const uint8_t alg_id[] = {
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86,
        0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
    };
    static const uint32_t params[KM_PARAM_COUNT - 1][2] = {
        { KM_TAG_ALGORITHM, KM_ALG_RSA },
        { KM_TAG_PURPOSE, KM_PURPOSE_SIGN },
        { KM_TAG_DIGEST, KM_DIGEST_NONE },
        { KM_TAG_PADDING, KM_PAD_NONE },
    };
    uint8_t e[KM_ORACLE_MAX_E_LEN];
    uint8_t rsa_body[1024], rsa[1024], pk_body[1024];
    size_t e_len = km_oracle_e_len(spec);

    if (!buf || !e_len || cap < KM_REQ_MAX) return 0;
    if (spec->mode == KM_ORACLE_MISMATCH) {
        memcpy(e, exponent, 5);
        e[4] = 2;
    } else {
        memcpy(e, exponent, 5);
        if (spec->mode == KM_ORACLE_PROBE) {
            memcpy(e + 5, spec->known, spec->known_len);
            e[e_len - 1] = spec->guess;
        }
    }

    memset(buf, 0, KM_REQ_LEN);
    struct der rb = { rsa_body, 0, sizeof rsa_body, 0 };
    put(&rb, "\x02\x01\x00", 3);
    put_uint(&rb, key_n, sizeof key_n);
    put_hdr(&rb, 0x02, e_len);
    put(&rb, e, e_len);
    put_uint(&rb, key_d, sizeof key_d);
    put_uint(&rb, key_p, sizeof key_p);
    put_uint(&rb, key_q, sizeof key_q);
    put_uint(&rb, key_dp, sizeof key_dp);
    put_uint(&rb, key_dq, sizeof key_dq);
    put_uint(&rb, key_qinv, sizeof key_qinv);

    struct der r = { rsa, 0, sizeof rsa, 0 };
    put_wrapped(&r, 0x30, &rb);
    struct der pb = { pk_body, 0, sizeof pk_body, 0 };
    put(&pb, "\x02\x01\x00", 3);
    put(&pb, alg_id, sizeof alg_id);
    put_wrapped(&pb, 0x04, &r);
    struct der out = { buf + KM_KEYDATA_OFF, 0, KM_REQ_LEN - KM_KEYDATA_OFF, 0 };
    put_wrapped(&out, 0x30, &pb);
    if (rb.err || r.err || pb.err || out.err) return 0;

    put_le32(buf + 0x00, KM_CMD_IMPORT_KEY);
    put_le32(buf + 0x04, KM_FORMAT_PKCS8);
    put_le32(buf + 0x08, KM_REQ_HDR);
    put_le32(buf + 0x0c, KM_PARAM_COUNT);
    put_le32(buf + 0x10, KM_KEYDATA_OFF);
    put_le32(buf + 0x14, (uint32_t)out.len);
    for (unsigned i = 0; i < KM_PARAM_COUNT - 1; i++) {
        uint8_t *pp = buf + KM_REQ_HDR + i * KM_PARAM_SIZE;
        put_le32(pp, params[i][0]);
        put_le32(pp + 4, params[i][1]);
    }
    uint8_t *pp = buf + KM_REQ_HDR + (KM_PARAM_COUNT - 1) * KM_PARAM_SIZE;
    put_le32(pp, KM_TAG_RSA_PUBLIC_EXPONENT);
    put_le32(pp + 4, (uint32_t)KM_RSA_EXPONENT);
    put_le32(pp + 8, (uint32_t)(KM_RSA_EXPONENT >> 32));
    return KM_REQ_LEN;
}

int km_oracle_validate_get_version(const uint8_t *req, size_t req_len)
{
    return req && req_len == 4 && rd32(req) == KM_CMD_GET_VERSION;
}

static int der_take(const uint8_t **p, size_t *left, uint8_t want,
                    const uint8_t **value, size_t *value_len)
{
    size_t n;
    if (*left < 2 || (*p)[0] != want) return 0;
    n = (*p)[1];
    *p += 2;
    *left -= 2;
    if (n & 0x80) {
        unsigned k = n & 0x7f;
        if ((k != 1 && k != 2) || *left < k) return 0;
        n = 0;
        for (unsigned i = 0; i < k; i++) n = (n << 8) | (*p)[i];
        *p += k;
        *left -= k;
    }
    if (n > *left) return 0;
    *value = *p;
    *value_len = n;
    *p += n;
    *left -= n;
    return 1;
}

static int request_exponent(const uint8_t *req, size_t req_len,
                            const uint8_t **e, size_t *e_len)
{
    static const uint32_t tags[KM_PARAM_COUNT] = {
        KM_TAG_ALGORITHM, KM_TAG_PURPOSE, KM_TAG_DIGEST, KM_TAG_PADDING,
        KM_TAG_RSA_PUBLIC_EXPONENT,
    };
    static const uint32_t values[KM_PARAM_COUNT - 1] = {
        KM_ALG_RSA, KM_PURPOSE_SIGN, KM_DIGEST_NONE, KM_PAD_NONE,
    };
    const uint8_t *p, *v;
    size_t left, n;

    if (!req || req_len != KM_REQ_LEN ||
        rd32(req) != KM_CMD_IMPORT_KEY || rd32(req + 4) != KM_FORMAT_PKCS8 ||
        rd32(req + 8) != KM_REQ_HDR || rd32(req + 12) != KM_PARAM_COUNT ||
        rd32(req + 16) != KM_KEYDATA_OFF || rd32(req + 20) == 0 ||
        rd32(req + 20) > req_len - KM_KEYDATA_OFF) return 0;
    for (unsigned i = 0; i < KM_PARAM_COUNT - 1; i++) {
        const uint8_t *pp = req + KM_REQ_HDR + i * KM_PARAM_SIZE;
        if (rd32(pp) != tags[i] || rd32(pp + 4) != values[i] || rd32(pp + 8) != 0)
            return 0;
    }
    const uint8_t *pp = req + KM_REQ_HDR + (KM_PARAM_COUNT - 1) * KM_PARAM_SIZE;
    if (rd32(pp) != KM_TAG_RSA_PUBLIC_EXPONENT ||
        rd32(pp + 4) != (uint32_t)KM_RSA_EXPONENT ||
        rd32(pp + 8) != (uint32_t)(KM_RSA_EXPONENT >> 32)) return 0;

    p = req + KM_KEYDATA_OFF;
    left = rd32(req + 20);
    if (!der_take(&p, &left, 0x30, &v, &n)) return 0;
    p = v;
    left = n;
    if (!der_take(&p, &left, 0x02, &v, &n) ||
        !der_take(&p, &left, 0x30, &v, &n) ||
        !der_take(&p, &left, 0x04, &v, &n)) return 0;
    p = v;
    left = n;
    if (!der_take(&p, &left, 0x30, &v, &n)) return 0;
    p = v;
    left = n;
    if (!der_take(&p, &left, 0x02, &v, &n) ||
        !der_take(&p, &left, 0x02, &v, &n) ||
        !der_take(&p, &left, 0x02, e, e_len)) return 0;
    return 1;
}

int km_oracle_validate_import_req(const uint8_t *req, size_t req_len)
{
    static const uint8_t prefix[5] = { 0x01, 0x00, 0x00, 0x00, 0x01 };
    struct km_oracle_spec spec;
    const uint8_t *e;
    size_t e_len, rebuilt_len;
    uint8_t rebuilt[KM_REQ_MAX];

    if (!request_exponent(req, req_len, &e, &e_len)) return 0;
    memset(&spec, 0, sizeof spec);
    if (e_len == 5 && !memcmp(e, prefix, 5)) {
        spec.mode = KM_ORACLE_CONTROL;
    } else if (e_len == 5 && e[0] == 1 && e[1] == 0 && e[2] == 0 &&
               e[3] == 0 && e[4] == 2) {
        spec.mode = KM_ORACLE_MISMATCH;
    } else if (e_len >= 6 && e_len <= KM_ORACLE_MAX_E_LEN &&
               !memcmp(e, prefix, 5)) {
        spec.mode = KM_ORACLE_PROBE;
        spec.known_len = e_len - 6;
        spec.target = KM_ORACLE_FIRST_TARGET + (unsigned)spec.known_len;
        memcpy(spec.known, e + 5, spec.known_len);
        spec.guess = e[e_len - 1];
    } else {
        return 0;
    }
    rebuilt_len = km_oracle_build_import_req(rebuilt, sizeof rebuilt, &spec);
    return rebuilt_len == req_len && !memcmp(rebuilt, req, req_len);
}

enum km_oracle_response km_oracle_classify_response(const uint8_t *rsp,
                                                    size_t rsp_cap,
                                                    size_t e_len)
{
    size_t expected = km_oracle_expected_total(e_len);
    int32_t status;

    if (!rsp || rsp_cap < 0x20 || !expected) return KM_ORACLE_RESPONSE_INCONCLUSIVE;
    status = (int32_t)rd32(rsp);
    if (status == 0 && rd32(rsp + 4) == expected &&
        rd32(rsp + 8) == 0x20 && rd32(rsp + 12) == expected - 0x20 &&
        expected <= rsp_cap) return KM_ORACLE_RESPONSE_MATCH;
    if (status == -44) {
        for (unsigned i = 4; i < 0x20; i++)
            if (rsp[i] != 0) return KM_ORACLE_RESPONSE_INCONCLUSIVE;
        return KM_ORACLE_RESPONSE_MISMATCH;
    }
    return KM_ORACLE_RESPONSE_INCONCLUSIVE;
}
