#ifndef KM_READ_CHAIN_REQ_H
#define KM_READ_CHAIN_REQ_H

#include <stddef.h>
#include <stdint.h>

#define KM_READ_REQ_LEN 780u
#define KM_READ_BUF_LEN 4096u
#define KM_READ_EXP_LEN 0xb8u
#define KM_READ_KEYDATA_OFF 0x48u
#define KM_READ_EXP_OFF 0xafu
#define KM_READ_PATCH_EXP_OFF 0x28u
#define KM_READ_PATCH_OFF (KM_READ_EXP_OFF + KM_READ_PATCH_EXP_OFF)
#define KM_READ_SENTINEL 0xa5u

#define KM_WRITE_ENTRY_OFF 0xb87cu
#define KM_WRITE_PATCH_OFF2 (KM_READ_EXP_OFF + 0x30u)

struct km_chain_params {
    uint64_t base;
    uint64_t canary;
    uint64_t fp;
};

size_t km_read_chain_build(uint8_t *req, size_t cap,
                           const struct km_chain_params *p);
int km_read_chain_validate(const uint8_t *req, size_t len,
                           const struct km_chain_params *p);
size_t km_write_chain_build(uint8_t *req, size_t cap,
                            const struct km_chain_params *p);
int km_write_chain_validate(const uint8_t *req, size_t len,
                            const struct km_chain_params *p);
size_t km_read_chain_find_exponent(const uint8_t *req, size_t len);
int km_read_chain_record_valid(const uint8_t *buf, size_t len);

#endif
