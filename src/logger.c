/**
 * logger.c - Structured logging implementation
 */
#define _POSIX_C_SOURCE 200809L

#include "logger.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <time.h>
#include <pthread.h>

/* ================================================================
 * Static state
 * ================================================================ */

static FILE        *g_log_fp      = NULL;
static int          g_log_level   = LOG_INFO;
static pthread_mutex_t g_log_lock = PTHREAD_MUTEX_INITIALIZER;

/* Ring buffer for log entries */
static char         g_log_ring[LOG_RING_SIZE][LOG_LINE_MAX];
static int          g_log_ring_idx = 0;
static pthread_mutex_t g_log_ring_lock = PTHREAD_MUTEX_INITIALIZER;

/* Audit log */
static FILE        *g_audit_fp    = NULL;
static pthread_mutex_t g_audit_lock = PTHREAD_MUTEX_INITIALIZER;

/* Audit ring buffer */
static char         g_audit_ring[LOG_RING_SIZE][LOG_LINE_MAX];
static int          g_audit_ring_idx = 0;
static pthread_mutex_t g_audit_ring_lock = PTHREAD_MUTEX_INITIALIZER;

/* ================================================================
 * Level name helper
 * ================================================================ */

static const char *level_name(int level)
{
    switch (level) {
    case LOG_DEBUG: return "DEBUG";
    case LOG_INFO:  return "INFO ";
    case LOG_WARN:  return "WARN ";
    case LOG_ERROR: return "ERROR";
    case LOG_FATAL: return "FATAL";
    default:        return "?????";
    }
}

/* ================================================================
 * General logger
 * ================================================================ */

void logger_open(const char *file, int level)
{
    pthread_mutex_lock(&g_log_lock);

    if (g_log_fp && g_log_fp != stderr) {
        fclose(g_log_fp);
    }

    if (file) {
        g_log_fp = fopen(file, "a");
        if (!g_log_fp) {
            g_log_fp = stderr;
            fprintf(stderr, "WARN: cannot open log file '%s', using stderr\n", file);
        }
    } else {
        g_log_fp = stderr;
    }

    g_log_level = level;
    pthread_mutex_unlock(&g_log_lock);
}

void logger_close(void)
{
    pthread_mutex_lock(&g_log_lock);
    if (g_log_fp && g_log_fp != stderr) {
        fclose(g_log_fp);
    }
    g_log_fp = NULL;
    pthread_mutex_unlock(&g_log_lock);
}

void logger_write(int level, const char *file, int line,
                  const char *func, const char *fmt, ...)
{
    char    timebuf[32];
    char    msgbuf[2048];
    time_t  now;
    struct tm tm_info;
    va_list args;

    if (level < g_log_level)
        return;

    /* Timestamp */
    now = time(NULL);
    localtime_r(&now, &tm_info);
    strftime(timebuf, sizeof(timebuf), "%Y-%m-%d %H:%M:%S", &tm_info);

    /* Format message */
    va_start(args, fmt);
    vsnprintf(msgbuf, sizeof(msgbuf), fmt, args);
    va_end(args);

    /* Write to log */
    pthread_mutex_lock(&g_log_lock);
    if (g_log_fp) {
        fprintf(g_log_fp, "[%s] [%s] %s:%d (%s) %s\n",
                timebuf, level_name(level), file, line, func, msgbuf);
        fflush(g_log_fp);
    }
    pthread_mutex_unlock(&g_log_lock);

    /* Store in ring buffer */
    pthread_mutex_lock(&g_log_ring_lock);
    snprintf(g_log_ring[g_log_ring_idx], LOG_LINE_MAX,
             "[%s] [%s] %s", timebuf, level_name(level), msgbuf);
    g_log_ring_idx = (g_log_ring_idx + 1) % LOG_RING_SIZE;
    pthread_mutex_unlock(&g_log_ring_lock);
}

/* ================================================================
 * Audit logger
 * ================================================================ */

void audit_log_open(const char *file)
{
    pthread_mutex_lock(&g_audit_lock);
    if (g_audit_fp) {
        fclose(g_audit_fp);
    }
    if (file) {
        g_audit_fp = fopen(file, "a");
    }
    pthread_mutex_unlock(&g_audit_lock);
}

void audit_log_write(const char *session_id, const char *client_ip,
                     const char *user, const char *backend,
                     const char *command, const char *filter_action)
{
    char timebuf[32];
    time_t now;
    struct tm tm_info;

    now = time(NULL);
    localtime_r(&now, &tm_info);
    strftime(timebuf, sizeof(timebuf), "%Y-%m-%d %H:%M:%S", &tm_info);

    /* Write to audit file */
    pthread_mutex_lock(&g_audit_lock);
    if (g_audit_fp) {
        fprintf(g_audit_fp, "[%s] session=%s client=%s user=%s backend=%s "
                "action=%s cmd=\"%s\"\n",
                timebuf, session_id ? session_id : "-",
                client_ip ? client_ip : "-",
                user ? user : "-",
                backend ? backend : "-",
                filter_action ? filter_action : "ALLOW",
                command ? command : "");
        fflush(g_audit_fp);
    }
    pthread_mutex_unlock(&g_audit_lock);

    /* Store in ring buffer */
    pthread_mutex_lock(&g_audit_ring_lock);
    snprintf(g_audit_ring[g_audit_ring_idx], LOG_LINE_MAX,
             "{\"time\":\"%s\",\"session\":\"%s\",\"client\":\"%s\","
             "\"user\":\"%s\",\"backend\":\"%s\",\"action\":\"%s\",\"cmd\":\"%s\"}",
             timebuf, session_id ? session_id : "",
             client_ip ? client_ip : "",
             user ? user : "",
             backend ? backend : "",
             filter_action ? filter_action : "ALLOW",
             command ? command : "");
    g_audit_ring_idx = (g_audit_ring_idx + 1) % LOG_RING_SIZE;
    pthread_mutex_unlock(&g_audit_ring_lock);

    log_debug("AUDIT: session=%s cmd=\"%s\" action=%s",
              session_id ? session_id : "-", command ? command : "",
              filter_action ? filter_action : "ALLOW");
}

void audit_log_close(void)
{
    pthread_mutex_lock(&g_audit_lock);
    if (g_audit_fp) {
        fclose(g_audit_fp);
        g_audit_fp = NULL;
    }
    pthread_mutex_unlock(&g_audit_lock);
}

/* ================================================================
 * Ring buffer retrieval (for web UI)
 * ================================================================ */

char *logger_get_recent(int count)
{
    char *result;
    int   pos;
    int   i;
    int   total;
    int   start;
    char *p;

    if (count <= 0 || count > LOG_RING_SIZE)
        count = 100;

    pthread_mutex_lock(&g_log_ring_lock);

    /* Estimate size: each entry ~ LOG_LINE_MAX bytes in JSON */
    total = count * (LOG_LINE_MAX + 64);
    result = malloc((size_t)total + 8);
    if (!result) {
        pthread_mutex_unlock(&g_log_ring_lock);
        return strdup("[]");
    }

    p = result;
    p += snprintf(p, (size_t)(total - (p - result)), "[");

    /* Walk backwards from current position */
    start = (g_log_ring_idx - count + LOG_RING_SIZE) % LOG_RING_SIZE;
    for (i = 0; i < count; i++) {
        pos = (start + i) % LOG_RING_SIZE;
        if (g_log_ring[pos][0] == '\0')
            continue;
        if (i > 0)
            p += snprintf(p, (size_t)(total - (p - result)), ",");
        p += snprintf(p, (size_t)(total - (p - result)),
                      "\"%s\"", g_log_ring[pos]);
    }
    p += snprintf(p, (size_t)(total - (p - result)), "]");

    pthread_mutex_unlock(&g_log_ring_lock);
    return result;
}

char *audit_get_recent(int count)
{
    char *result;
    int   pos;
    int   i;
    int   total;
    int   start;
    char *p;

    if (count <= 0 || count > LOG_RING_SIZE)
        count = 100;

    pthread_mutex_lock(&g_audit_ring_lock);

    total = count * (LOG_LINE_MAX + 64);
    result = malloc((size_t)total + 8);
    if (!result) {
        pthread_mutex_unlock(&g_audit_ring_lock);
        return strdup("[]");
    }

    p = result;
    p += snprintf(p, (size_t)(total - (p - result)), "[");

    start = (g_audit_ring_idx - count + LOG_RING_SIZE) % LOG_RING_SIZE;
    for (i = 0; i < count; i++) {
        pos = (start + i) % LOG_RING_SIZE;
        if (g_audit_ring[pos][0] == '\0')
            continue;
        if (p > result + 1) {
            /* Not the first element */
            p[-1] = ',';
            *p = '\0';  /* temporarily */
        }
        p += snprintf(p, (size_t)(total - (p - result)),
                      "%s", g_audit_ring[pos]);
    }
    strcpy(p, "]");

    pthread_mutex_unlock(&g_audit_ring_lock);
    return result;
}
