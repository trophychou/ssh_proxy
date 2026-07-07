/**
 * logger.h - Structured logging with levels
 *
 * Supports:
 *   - File and stderr output
 *   - Timestamp-prefixed log lines
 *   - In-memory ring buffer for recent entries (consumed by web UI)
 *   - Separate audit log for command records
 */
#ifndef LOGGER_H
#define LOGGER_H

#include "common.h"

/* ================================================================
 * General logger
 * ================================================================ */

/**
 * Open the log file. If `file` is NULL, logs go to stderr.
 * `level` sets the minimum severity to output.
 */
void logger_open(const char *file, int level);

/**
 * Close the log file.
 */
void logger_close(void);

/**
 * Write a log entry. Use the convenience macros below instead of
 * calling this directly.
 */
void logger_write(int level, const char *file, int line,
                  const char *func, const char *fmt, ...)
#ifdef __GNUC__
    __attribute__((format(printf, 5, 6)))
#endif
    ;

/* Convenience macros - ##__VA_ARGS__ handles empty variadic args (GNU extension) */
#define log_debug(fmt, ...) \
    logger_write(LOG_DEBUG, __FILE__, __LINE__, __func__, fmt, ##__VA_ARGS__)
#define log_info(fmt, ...) \
    logger_write(LOG_INFO,  __FILE__, __LINE__, __func__, fmt, ##__VA_ARGS__)
#define log_warn(fmt, ...) \
    logger_write(LOG_WARN,  __FILE__, __LINE__, __func__, fmt, ##__VA_ARGS__)
#define log_error(fmt, ...) \
    logger_write(LOG_ERROR, __FILE__, __LINE__, __func__, fmt, ##__VA_ARGS__)
#define log_fatal(fmt, ...) \
    logger_write(LOG_FATAL, __FILE__, __LINE__, __func__, fmt, ##__VA_ARGS__)

/* ================================================================
 * Audit logger (command records)
 * ================================================================ */

/**
 * Open the audit log file.
 */
void audit_log_open(const char *file);

/**
 * Write a command audit entry.
 */
void audit_log_write(const char *session_id, const char *client_ip,
                     const char *user, const char *backend,
                     const char *command, const char *filter_action);

/**
 * Close the audit log file.
 */
void audit_log_close(void);

/* ================================================================
 * Log ring buffer (for web UI consumption)
 * ================================================================ */

#define LOG_RING_SIZE  512
#define LOG_LINE_MAX   512

/**
 * Retrieve the most recent `count` log entries from the ring buffer.
 * Returns a newly allocated JSON string; caller must free.
 */
char *logger_get_recent(int count);

/**
 * Retrieve the most recent `count` audit entries from the ring buffer.
 * Returns a newly allocated JSON string; caller must free.
 */
char *audit_get_recent(int count);

#endif /* LOGGER_H */
