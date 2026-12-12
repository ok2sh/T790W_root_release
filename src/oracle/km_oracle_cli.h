#ifndef KM_ORACLE_CLI_H
#define KM_ORACLE_CLI_H

#include "km_import_req.h"

int km_oracle_parse_probe(struct km_oracle_spec *spec, const char *target,
                          const char *known, const char *guess);

#endif
