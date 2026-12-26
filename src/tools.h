#ifndef HARN_TOOLS_H
#define HARN_TOOLS_H

#include "compact.h"

void tools_schema_json(Buf *out);

bool tools_execute(Store *s, const CompactCfg *cfg,
                   const char *name, const char *args_json, size_t args_len,
                   Buf *out, uint64_t *blob_id_out, bool *is_err_out);

#endif
