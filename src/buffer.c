/**
 * buffer.c - Dynamic byte-buffer implementation
 */
#include "buffer.h"
#include <stdlib.h>
#include <string.h>

buffer_t *buffer_create(int initial_cap)
{
    buffer_t *buf;

    if (initial_cap <= 0)
        initial_cap = BUFFER_DEFAULT_CAP;

    buf = calloc(1, sizeof(*buf));
    if (!buf)
        return NULL;

    buf->data = malloc((size_t)initial_cap);
    if (!buf->data) {
        free(buf);
        return NULL;
    }

    buf->len = 0;
    buf->cap = initial_cap;
    return buf;
}

void buffer_destroy(buffer_t *buf)
{
    if (!buf)
        return;
    SAFE_FREE(buf->data);
    SAFE_FREE(buf);
}

int buffer_ensure_capacity(buffer_t *buf, int additional)
{
    int needed;
    int new_cap;
    uint8_t *new_data;

    if (!buf)
        return -1;

    needed = buf->len + additional;
    if (needed <= buf->cap)
        return 0;

    /* Geometric growth: double until we have enough */
    new_cap = buf->cap;
    while (new_cap < needed) {
        new_cap *= 2;
        if (new_cap > BUFFER_MAX_CAP) {
            new_cap = BUFFER_MAX_CAP;
            break;
        }
    }

    if (new_cap < needed)
        return -1;

    new_data = realloc(buf->data, (size_t)new_cap);
    if (!new_data)
        return -1;

    buf->data = new_data;
    buf->cap = new_cap;
    return 0;
}

int buffer_append(buffer_t *buf, const uint8_t *data, int len)
{
    if (!buf || !data || len <= 0)
        return -1;

    if (buffer_ensure_capacity(buf, len) != 0)
        return -1;

    memcpy(buf->data + buf->len, data, (size_t)len);
    buf->len += len;
    return 0;
}

int buffer_consume(buffer_t *buf, int len)
{
    if (!buf || len <= 0)
        return -1;

    if (len > buf->len)
        len = buf->len;

    if (len < buf->len) {
        memmove(buf->data, buf->data + len, (size_t)(buf->len - len));
    }
    buf->len -= len;
    return 0;
}

void buffer_reset(buffer_t *buf)
{
    if (buf)
        buf->len = 0;
}

void buffer_compact(buffer_t *buf)
{
    uint8_t *new_data;

    if (!buf || buf->len == buf->cap)
        return;

    if (buf->len == 0) {
        SAFE_FREE(buf->data);
        buf->cap = 0;
        return;
    }

    new_data = realloc(buf->data, (size_t)buf->len);
    if (new_data) {
        buf->data = new_data;
        buf->cap = buf->len;
    }
}
