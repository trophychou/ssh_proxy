/**
 * config.h - Configuration structs and loader
 *
 * Defines the configuration structures for the SSH proxy server,
 * backends, and provides load/reload functions from JSON files.
 */
#ifndef CONFIG_H
#define CONFIG_H

#include "common.h"

/* ================================================================
 * Backend server configuration
 * ================================================================ */

typedef struct {
    char   *name;                    /* unique identifier */
    char   *host;                    /* backend hostname or IP */
    int     port;                    /* SSH port (default 22) */
    char   *auth_type;              /* "password", "publickey", "rpc" */
    char   *username;               /* default username for this backend */
    char   *password;               /* plaintext password (or encrypted) */
    char   *private_key_file;       /* path to private key */
    char   *private_key_passphrase; /* passphrase for private key */
    int     connect_timeout_sec;    /* connection timeout */
    int     channel_timeout_sec;    /* channel I/O timeout */
    bool    enable_pty;             /* request PTY on shell channels */
    char   *pty_term;              /* terminal type string, e.g. "xterm-256color" */
    bool    log_commands;           /* per-backend override for command logging */
} backend_config_t;

/* ================================================================
 * Main proxy configuration
 * ================================================================ */

typedef struct {
    /* Network */
    char   *listen_address;          /* bind address, e.g. "0.0.0.0" */
    int     listen_port;             /* SSH listen port, default 2222 */
    char   *host_key_file;           /* SSH host RSA key path */
    char   *rsa_key_file;
    char   *ecdsa_key_file;
    char   *ed25519_key_file;
    char   *dsa_key_file;

    /* Connection limits */
    int     max_sessions;             /* 0 = unlimited */
    int     max_channels_per_session;
    int     session_timeout_sec;      /* idle timeout, 0 = no timeout */
    int     session_buffer_limit;     /* per-direction buffer cap in bytes */

    /* Thread pool */
    int     worker_threads;           /* 0 = auto (2x CPU cores) */

    /* Logging */
    char   *log_file;                 /* NULL = stderr */
    int     log_level;                /* 0=DEBUG, 1=INFO, 2=WARN, 3=ERROR */
    char   *audit_log_file;           /* command audit trail */

    /* RPC */
    char   *rpc_auth_url;             /* external auth verification URL */
    char   *rpc_config_url;           /* external config service URL */
    char   *rpc_api_key;              /* API key for RPC calls */
    int     rpc_timeout_ms;           /* RPC request timeout */
    int     rpc_retries;              /* number of retries on failure */

    /* Web UI */
    bool    web_enabled;
    int     web_port;                 /* default 8443 */
    char   *web_bind_address;
    char   *web_static_dir;           /* path to web/ directory */

    /* IPC */
    char   *ipc_socket_path;          /* Unix domain socket path */

    /* Filter */
    char   *filter_rules_file;        /* path to filter_rules.conf */

    /* Backend mapping */
    char   *backends_file;            /* path to backends.conf */
    char   *user_backend_map_file;    /* optional user->backend mapping */

    /* Terminal parser */
    char   *default_prompt_pattern;   /* regex for shell prompt detection */
    bool    terminal_parser_enabled;
} proxy_config_t;

/* ================================================================
 * Configuration loader functions
 * ================================================================ */

/**
 * Load main proxy configuration from a JSON file.
 * Returns 0 on success, -1 on failure (error is logged).
 */
int config_load(const char *path, proxy_config_t *out);

/**
 * Reload configuration at runtime. The old configuration is freed
 * and replaced.
 */
int config_reload(const char *path, proxy_config_t *out);

/**
 * Free all memory associated with a proxy_config_t.
 */
void config_free(proxy_config_t *cfg);

/**
 * Load backend configurations from a JSON file.
 * Returns 0 on success, -1 on failure.
 * On success, *out points to a newly allocated array and *count is set.
 * Caller must free with backends_free().
 */
int backends_load(const char *path, backend_config_t ***out, int *count);

/**
 * Free a backend config array.
 */
void backends_free(backend_config_t **backends, int count);

/**
 * Find a backend by name. Returns NULL if not found.
 */
backend_config_t *backend_find_by_name(backend_config_t **list, int count,
                                        const char *name);

/**
 * Load filter rules from a JSON file.
 * Returns 0 on success, -1 on failure.
 * On success, *out points to a newly allocated array and *count is set.
 */
struct filter_rule;
int filter_rules_load(const char *path, struct filter_rule ***out, int *count);

/**
 * Free a filter rules array.
 */
void filter_rules_free(struct filter_rule **rules, int count);

/**
 * Initialize proxy_config_t with safe defaults.
 */
void config_set_defaults(proxy_config_t *cfg);

#endif /* CONFIG_H */
