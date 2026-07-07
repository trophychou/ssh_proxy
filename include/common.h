/**
 * common.h - Shared macros, typedefs, and platform abstractions
 *
 * SSH Proxy - A multi-threaded SSH proxy server with command filtering
 */
#ifndef COMMON_H
#define COMMON_H

#include <stdint.h>
#include <stdbool.h>
#include <stdatomic.h>
#include <unistd.h>
#include <sys/types.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <time.h>
#include <errno.h>
#include <pthread.h>

/* ================================================================
 * Compile-time constants
 * ================================================================ */

#define SSH_PROXY_VERSION           "1.0.0"
#define SSH_PROXY_NAME              "ssh_proxy"

/* Connection limits */
#define MAX_SESSIONS                2048
#define MAX_CHANNELS_PER_SESSION    64
#define MAX_RULES                   4096
#define MAX_BACKENDS                256
#define MAX_LISTEN_BACKLOG          128
#define SESSION_ID_LEN              37      /* UUID string length */
#define COMMAND_MAX_LEN             8192
#define IPC_MAX_PAYLOAD             (256 * 1024)

/* Buffer defaults */
#define BUFFER_DEFAULT_CAP          4096
#define BUFFER_MAX_CAP              (64 * 1024 * 1024)

/* Auth cache */
#define AUTH_CACHE_SIZE             64
#define AUTH_CACHE_TTL              300     /* 5 minutes */

/* Timeouts (seconds) */
#define DEFAULT_SESSION_TIMEOUT     3600
#define DEFAULT_CONNECT_TIMEOUT     10
#define DEFAULT_CHANNEL_TIMEOUT     30
#define DEFAULT_RPC_TIMEOUT_MS      5000

/* ================================================================
 * Utility macros
 * ================================================================ */

#define ARRAY_SIZE(arr)             (sizeof(arr) / sizeof((arr)[0]))
#define MIN(a, b)                   ((a) < (b) ? (a) : (b))
#define MAX(a, b)                   ((a) > (b) ? (a) : (b))
#define CLAMP(v, lo, hi)            (MIN(MAX((v), (lo)), (hi)))

#define SAFE_FREE(ptr)              do { free(ptr); (ptr) = NULL; } while (0)
#define SAFE_FCLOSE(fp)             do { if (fp) { fclose(fp); (fp) = NULL; } } while (0)

/* UNUSED macro to suppress compiler warnings */
#define UNUSED(x)                   ((void)(x))

/* ================================================================
 * Platform detection & headers
 * ================================================================ */

#if defined(__linux__)
  #define PLATFORM_LINUX           1
  #ifndef _GNU_SOURCE
    #define _GNU_SOURCE
  #endif
  #include <sys/socket.h>
  #include <sys/un.h>
  #include <netinet/in.h>
  #include <arpa/inet.h>
  #include <unistd.h>
  #include <sys/mman.h>
#elif defined(_WIN32) || defined(__MINGW32__)
  #define PLATFORM_WINDOWS         1
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #include <winsock2.h>
  #include <ws2tcpip.h>
  #include <windows.h>
  #include <unistd.h>
  #include <io.h>
  /* Winsock compatibility */
  #define SHUT_RDWR       SD_BOTH
  typedef int socklen_t;
  typedef SSIZE_T ssize_t;
  /* mmap stubs (shared memory not available on Windows) */
  #define MAP_FAILED  NULL
  #define MAP_SHARED  1
  #define PROT_READ   1
  #define PROT_WRITE  2
  static inline void *shm_mmap(void *addr, size_t len, int prot, int flags,
                               int fd, off_t offset) {
      (void)addr; (void)len; (void)prot; (void)flags;
      (void)fd; (void)offset;
      return MAP_FAILED;
  }
  static inline int shm_munmap(void *addr, size_t len) {
      (void)addr; (void)len;
      return -1;
  }
  #undef  mmap
  #define mmap(addr,len,prot,flags,fd,off) shm_mmap(addr,len,prot,flags,fd,off)
  #undef  munmap
  #define munmap(addr,len) shm_munmap(addr,len)
  #define shm_open(name,oflag,mode) ((void)(name),(void)(oflag),(void)(mode), -1)
  #define shm_unlink(name) ((void)(name), -1)
  /* Missing POSIX functions */
  #ifndef SIGHUP
    #define SIGHUP 1    /* not a real signal on Windows, just for compilation */
  #endif
  static inline char *_strndup(const char *s, size_t n) {
      size_t len = strlen(s);
      if (len > n) len = n;
      char *r = (char *)malloc(len + 1);
      if (r) { memcpy(r, s, len); r[len] = '\0'; }
      return r;
  }
  #define strndup(s,n) _strndup(s,n)
#else
  #error "Unsupported platform"
#endif

/* ================================================================
 * Inter-process communication message types
 * ================================================================ */

typedef enum {
    /* Web -> Proxy (requests) */
    IPC_REQ_STATS              = 0x0001,
    IPC_REQ_SESSION_LIST       = 0x0002,
    IPC_REQ_SESSION_DETAIL     = 0x0003,
    IPC_REQ_SESSION_KILL       = 0x0004,
    IPC_REQ_CONFIG_RELOAD      = 0x0005,
    IPC_REQ_FILTER_RELOAD      = 0x0006,
    IPC_REQ_AUDIT_TAIL         = 0x0007,

    /* Proxy -> Web (responses) */
    IPC_RESP_OK                = 0x8001,
    IPC_RESP_ERR               = 0x8002,

    /* Proxy -> Web (unsolicited push events) */
    IPC_EVENT_SESSION_NEW      = 0xC001,
    IPC_EVENT_SESSION_END      = 0xC002,
    IPC_EVENT_STATS_UPDATE     = 0xC003,
} ipc_msg_type_t;

/* ================================================================
 * Log levels
 * ================================================================ */

typedef enum {
    LOG_DEBUG = 0,
    LOG_INFO  = 1,
    LOG_WARN  = 2,
    LOG_ERROR = 3,
    LOG_FATAL = 4,
} log_level_t;

/* ================================================================
 * Session states
 * ================================================================ */

typedef enum {
    SESSION_NEW,                  /* fd accepted, SSH handshake pending */
    SESSION_KE_CLIENT,            /* key exchange with client in progress */
    SESSION_AUTH_CLIENT,          /* authenticating client */
    SESSION_RESOLVING_BACKEND,    /* determining target backend */
    SESSION_CONNECTING_BACKEND,   /* TCP + SSH connect to backend */
    SESSION_AUTH_BACKEND,         /* authenticating to backend */
    SESSION_ACTIVE,               /* channels open, data flowing */
    SESSION_CLOSING,              /* channels being torn down */
    SESSION_CLOSED,               /* fully terminated, awaiting cleanup */
} session_state_t;

/* ================================================================
 * Channel types
 * ================================================================ */

typedef enum {
    CHAN_SHELL,
    CHAN_EXEC,
    CHAN_SUBSYSTEM,
    CHAN_TCP_FORWARD_DIRECT,
    CHAN_X11,
} channel_type_t;

/* ================================================================
 * Filter related types
 * ================================================================ */

typedef enum {
    FILTER_ALLOW,
    FILTER_DENY,
    FILTER_WARN,
    FILTER_LOG,
} filter_action_t;

typedef enum {
    MATCH_EXACT,
    MATCH_REGEX,
    MATCH_GLOB,
} match_type_t;

/* ================================================================
 * Authentication results
 * ================================================================ */

typedef enum {
    AUTH_OK,
    AUTH_FAIL_INVALID_CREDS,
    AUTH_FAIL_NO_BACKEND,
    AUTH_FAIL_BACKEND_UNREACHABLE,
    AUTH_FAIL_RPC_TIMEOUT,
    AUTH_FAIL_INTERNAL,
} auth_result_t;

/* ================================================================
 * Terminal parser states
 * ================================================================ */

typedef enum {
    TSTATE_NORMAL,                /* accumulating printable characters */
    TSTATE_ESC,                   /* saw 0x1B, waiting for next byte */
    TSTATE_CSI,                   /* inside ESC[ ... sequence */
    TSTATE_OSC,                   /* inside ESC] ... sequence */
    TSTATE_DCS,                   /* inside ESC P ... sequence */
} tparser_state_t;

#endif /* COMMON_H */
