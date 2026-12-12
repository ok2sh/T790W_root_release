#ifndef KM_IMPORT_REQ_H
#define KM_IMPORT_REQ_H

#include <stddef.h>
#include <stdint.h>

#define KM_CMD_GET_VERSION 0x200u
#define KM_CMD_IMPORT_KEY 0x10bu

#define KM_TAG_ALGORITHM 0x10000002u
#define KM_TAG_PURPOSE 0x20000001u
#define KM_TAG_DIGEST 0x20000005u
#define KM_TAG_PADDING 0x20000006u
#define KM_TAG_RSA_PUBLIC_EXPONENT 0x500000c8u
#define KM_ALG_RSA 1u
#define KM_PURPOSE_SIGN 2u
#define KM_DIGEST_NONE 0u
#define KM_PAD_NONE 1u
#define KM_RSA_EXPONENT 0x100000001ULL
#define KM_FORMAT_PKCS8 1u

#define KM_REQ_HDR 0x18u
#define KM_PARAM_SIZE 12u
#define KM_PARAM_COUNT 5u
#define KM_KEYDATA_OFF (KM_REQ_HDR + KM_PARAM_COUNT * KM_PARAM_SIZE)
#define KM_REQ_MAX 0x600u
#define KM_REQ_LEN 780u
#define KM_RSP_MAX 0xa00u

#define KM_ORACLE_FIRST_TARGET 0xb5u
#define KM_ORACLE_LAST_TARGET 0xefu
#define KM_ORACLE_MAX_KNOWN (KM_ORACLE_LAST_TARGET - KM_ORACLE_FIRST_TARGET)
#define KM_ORACLE_MAX_E_LEN 64u

enum km_oracle_mode {
    KM_ORACLE_CONTROL = 0,
    KM_ORACLE_MISMATCH = 1,
    KM_ORACLE_PROBE = 2,
};

struct km_oracle_spec {
    enum km_oracle_mode mode;
    unsigned target;
    uint8_t known[KM_ORACLE_MAX_KNOWN];
    size_t known_len;
    uint8_t guess;
};

enum km_oracle_response {
    KM_ORACLE_RESPONSE_MATCH = 0,
    KM_ORACLE_RESPONSE_MISMATCH = 1,
    KM_ORACLE_RESPONSE_INCONCLUSIVE = 2,
};

int km_oracle_cmd_allowed(uint32_t cmd);
int km_oracle_spec_valid(const struct km_oracle_spec *spec);
size_t km_oracle_e_len(const struct km_oracle_spec *spec);
size_t km_oracle_expected_total(size_t e_len);
size_t km_oracle_build_import_req(uint8_t *buf, size_t cap,
                                  const struct km_oracle_spec *spec);
int km_oracle_validate_get_version(const uint8_t *req, size_t req_len);
int km_oracle_validate_import_req(const uint8_t *req, size_t req_len);
enum km_oracle_response km_oracle_classify_response(const uint8_t *rsp,
                                                    size_t rsp_cap,
                                                    size_t e_len);

#endif
