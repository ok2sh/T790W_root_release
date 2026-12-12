#include <stdlib.h>
#include <string.h>

#include "km_oracle_cli.h"

static int hex_digit(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int parse_target(const char *s, unsigned *target)
{
    char *end = NULL;
    unsigned long v = strtoul(s, &end, 0);
    if (!s[0] || !end || *end || v > 0xffffffffUL) return 0;
    *target = (unsigned)v;
    return 1;
}

static int parse_guess(const char *s, uint8_t *guess)
{
    char *end = NULL;
    unsigned long v = strtoul(s, &end, 16);
    if (!s[0] || !end || *end || v > 0xff) return 0;
    *guess = (uint8_t)v;
    return 1;
}

int km_oracle_parse_probe(struct km_oracle_spec *spec, const char *target,
                          const char *known, const char *guess)
{
    size_t hex_len, bytes;

    memset(spec, 0, sizeof *spec);
    spec->mode = KM_ORACLE_PROBE;
    if (!parse_target(target, &spec->target) || !parse_guess(guess, &spec->guess) ||
        spec->target < KM_ORACLE_FIRST_TARGET ||
        spec->target > KM_ORACLE_LAST_TARGET) return 0;
    bytes = spec->target - KM_ORACLE_FIRST_TARGET;
    if (!strcmp(known, "-")) {
        if (bytes != 0) return 0;
        spec->known_len = 0;
        return 1;
    }
    hex_len = strlen(known);
    if (hex_len != bytes * 2) return 0;
    for (size_t i = 0; i < bytes; i++) {
        int hi = hex_digit(known[i * 2]);
        int lo = hex_digit(known[i * 2 + 1]);
        if (hi < 0 || lo < 0) return 0;
        spec->known[i] = (uint8_t)(hi << 4 | lo);
    }
    spec->known_len = bytes;
    return 1;
}
