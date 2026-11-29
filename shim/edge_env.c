// SPDX-License-Identifier: Apache-2.0

// Minimal portable process environment setter for goose-edge (Goose slice ABI).

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#endif

typedef struct {
    const uint8_t *data;
    int64_t len;
} edge_bytes_ro;

int32_t edge_setenv(edge_bytes_ro key, edge_bytes_ro val) {
    char ckey[512];
    char cval[4096];
    if (!key.data || key.len <= 0 || (size_t)key.len >= sizeof(ckey)) {
        return -1;
    }
    if (val.len < 0 || (size_t)val.len >= sizeof(cval)) {
        return -1;
    }
    for (int64_t i = 0; i < key.len; i++) {
        if (key.data[i] == 0 || key.data[i] == '=') {
            return -1;
        }
    }
    for (int64_t i = 0; i < val.len; i++) {
        if (val.data && val.data[i] == 0) {
            return -1;
        }
    }
    memcpy(ckey, key.data, (size_t)key.len);
    ckey[key.len] = '\0';
    if (val.data && val.len > 0) {
        memcpy(cval, val.data, (size_t)val.len);
    }
    cval[val.len] = '\0';

#ifdef _WIN32
    if (!SetEnvironmentVariableA(ckey, val.len == 0 ? NULL : cval)) {
        if (val.len != 0 || GetLastError() != ERROR_ENVVAR_NOT_FOUND) {
            return -1;
        }
    }
    return _putenv_s(ckey, cval) == 0 ? 0 : -1;
#else
    if (val.len == 0) {
        return unsetenv(ckey) == 0 ? 0 : -1;
    }
    return setenv(ckey, cval, 1) == 0 ? 0 : -1;
#endif
}
