/**
 * buffer.h - Dynamic byte-buffer utilities
 *
 * Provides a simple dynamic buffer with geometric growth for efficient
 * memory usage in data relaying between SSH channels.
 */
#ifndef BUFFER_H
#define BUFFER_H

#include "common.h"

typedef struct {
    uint8_t *data;          /* underlying byte array */
    int      len;           /* bytes currently held */
    int      cap;           /* allocated capacity */
} buffer_t;

/**
 * Create a new buffer with the given initial capacity.
 * Returns NULL on allocation failure.
 */
buffer_t *buffer_create(int initial_cap);

/**
 * Free the buffer and its internal data.
 */
void buffer_destroy(buffer_t *buf);

/**
 * Append len bytes to the buffer, growing it geometrically if needed.
 * Returns 0 on success, -1 on memory allocation failure.
 */
int buffer_append(buffer_t *buf, const uint8_t *data, int len);

/**
 * Consume (remove) len bytes from the front of the buffer.
 * Shifts remaining data forward.
 */
int buffer_consume(buffer_t *buf, int len);

/**
 * Reset buffer length to 0 (does not free memory).
 */
void buffer_reset(buffer_t *buf);

/**
 * Ensure the buffer has at least `additional` bytes of free space.
 * Returns 0 on success, -1 on memory allocation failure.
 */
int buffer_ensure_capacity(buffer_t *buf, int additional);

/**
 * Compact the buffer: reallocate to exact size to save memory.
 */
void buffer_compact(buffer_t *buf);

/**
 * Return a pointer to the current read position and the number of
 * contiguous bytes available.
 */
static inline const uint8_t *buffer_read_ptr(const buffer_t *buf)
{
    return buf->data;
}

static inline int buffer_readable(const buffer_t *buf)
{
    return buf->len;
}

static inline uint8_t *buffer_write_ptr(buffer_t *buf)
{
    return buf->data + buf->len;
}

static inline int buffer_writable(const buffer_t *buf)
{
    return buf->cap - buf->len;
}

#endif /* BUFFER_H */
