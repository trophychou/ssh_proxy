/**
 * config.c - Configuration loading and management
 *
 * Uses jansson for JSON parsing. All configuration files are JSON.
 */
#include "config.h"
#include "logger.h"
#include <jansson.h>
#include <stdlib.h>
#include <string.h>

/* ================================================================
 * Forward declarations
 * ================================================================ */

struct filter_rule;

static int  load_json_file(const char *path, json_t **out);
static int  parse_proxy_config(json_t *root, proxy_config_t *cfg);
static int  parse_backend(json_t *obj, backend_config_t *be);
static void backend_config_clear(backend_config_t *be);

/* ================================================================
 * Helper: safe string duplication from JSON
 * ================================================================ */

static char *json_strdup(json_t *obj, const char *key, const char *dflt)
{
    json_t *val = json_object_get(obj, key);
    if (!val || !json_is_string(val))
        return dflt ? strdup(dflt) : NULL;
    return strdup(json_string_value(val));
}

static int json_int_val(json_t *obj, const char *key, int dflt)
{
    json_t *val = json_object_get(obj, key);
    if (!val || !json_is_integer(val))
        return dflt;
    return (int)json_integer_value(val);
}

static bool json_bool_val(json_t *obj, const char *key, bool dflt)
{
    json_t *val = json_object_get(obj, key);
    if (!val || !json_is_boolean(val))
        return dflt;
    return json_is_true(val);
}

/* ================================================================
 * JSON file loader
 * ================================================================ */

static int load_json_file(const char *path, json_t **out)
{
    json_error_t error;
    json_t *root;

    if (!path || !out)
        return -1;

    root = json_load_file(path, 0, &error);
    if (!root) {
        log_error("JSON parse error in %s: line %d: %s",
                  path, error.line, error.text);
        return -1;
    }

    *out = root;
    return 0;
}

/* ================================================================
 * Default configuration
 * ================================================================ */

void config_set_defaults(proxy_config_t *cfg)
{
    if (!cfg)
        return;

    memset(cfg, 0, sizeof(*cfg));

    cfg->listen_address         = strdup("0.0.0.0");
    cfg->listen_port            = 2222;
    cfg->host_key_file          = strdup("/etc/ssh_proxy/ssh_host_rsa_key");
    cfg->rsa_key_file           = NULL;
    cfg->ecdsa_key_file         = NULL;
    cfg->ed25519_key_file       = NULL;
    cfg->dsa_key_file           = NULL;

    cfg->max_sessions           = 0;    /* unlimited */
    cfg->max_channels_per_session = 16;
    cfg->session_timeout_sec    = 3600;
    cfg->session_buffer_limit   = 256 * 1024;

    cfg->worker_threads         = 0;    /* auto */

    cfg->log_file               = NULL; /* stderr */
    cfg->log_level              = LOG_INFO;
    cfg->audit_log_file         = strdup("/var/log/ssh_proxy/audit.log");

    cfg->rpc_auth_url           = NULL;
    cfg->rpc_config_url         = NULL;
    cfg->rpc_api_key            = NULL;
    cfg->rpc_timeout_ms         = 5000;
    cfg->rpc_retries            = 2;

    cfg->web_enabled            = true;
    cfg->web_port               = 8443;
    cfg->web_bind_address       = strdup("0.0.0.0");
    cfg->web_static_dir         = strdup("./web");

    cfg->ipc_socket_path        = strdup("/var/run/ssh_proxy/ipc.sock");

    cfg->filter_rules_file      = strdup("./config/filter_rules.conf");
    cfg->backends_file          = strdup("./config/backends.conf");
    cfg->user_backend_map_file  = NULL;

    cfg->default_prompt_pattern = strdup("[$#>] $");
    cfg->terminal_parser_enabled = true;
}

/* ================================================================
 * Main config load/reload
 * ================================================================ */

static int parse_proxy_config(json_t *root, proxy_config_t *cfg)
{
    if (!json_is_object(root)) {
        log_error("config root must be a JSON object");
        return -1;
    }

    /* Network */
    SAFE_FREE(cfg->listen_address);
    cfg->listen_address = json_strdup(root, "listen_address", "0.0.0.0");
    cfg->listen_port    = json_int_val(root, "listen_port", 2222);

    SAFE_FREE(cfg->host_key_file);
    cfg->host_key_file  = json_strdup(root, "host_key_file", NULL);
    SAFE_FREE(cfg->rsa_key_file);
    cfg->rsa_key_file   = json_strdup(root, "rsa_key_file", NULL);
    SAFE_FREE(cfg->ecdsa_key_file);
    cfg->ecdsa_key_file = json_strdup(root, "ecdsa_key_file", NULL);
    SAFE_FREE(cfg->ed25519_key_file);
    cfg->ed25519_key_file = json_strdup(root, "ed25519_key_file", NULL);

    /* Limits */
    cfg->max_sessions            = json_int_val(root, "max_sessions", 0);
    cfg->max_channels_per_session = json_int_val(root, "max_channels_per_session", 16);
    cfg->session_timeout_sec     = json_int_val(root, "session_timeout_sec", 3600);
    cfg->session_buffer_limit    = json_int_val(root, "session_buffer_limit", 262144);

    /* Thread pool */
    cfg->worker_threads  = json_int_val(root, "worker_threads", 0);

    /* Logging */
    SAFE_FREE(cfg->log_file);
    cfg->log_file        = json_strdup(root, "log_file", NULL);
    cfg->log_level       = json_int_val(root, "log_level", LOG_INFO);

    SAFE_FREE(cfg->audit_log_file);
    cfg->audit_log_file  = json_strdup(root, "audit_log_file", NULL);

    /* RPC */
    SAFE_FREE(cfg->rpc_auth_url);
    cfg->rpc_auth_url    = json_strdup(root, "rpc_auth_url", NULL);
    SAFE_FREE(cfg->rpc_config_url);
    cfg->rpc_config_url  = json_strdup(root, "rpc_config_url", NULL);
    SAFE_FREE(cfg->rpc_api_key);
    cfg->rpc_api_key     = json_strdup(root, "rpc_api_key", NULL);
    cfg->rpc_timeout_ms  = json_int_val(root, "rpc_timeout_ms", 5000);
    cfg->rpc_retries     = json_int_val(root, "rpc_retries", 2);

    /* Web UI */
    cfg->web_enabled     = json_bool_val(root, "web_enabled", true);
    cfg->web_port        = json_int_val(root, "web_port", 8443);
    SAFE_FREE(cfg->web_bind_address);
    cfg->web_bind_address = json_strdup(root, "web_bind_address", "0.0.0.0");
    SAFE_FREE(cfg->web_static_dir);
    cfg->web_static_dir  = json_strdup(root, "web_static_dir", "./web");

    /* IPC */
    SAFE_FREE(cfg->ipc_socket_path);
    cfg->ipc_socket_path = json_strdup(root, "ipc_socket_path",
                                       "/var/run/ssh_proxy/ipc.sock");

    /* Filter */
    SAFE_FREE(cfg->filter_rules_file);
    cfg->filter_rules_file = json_strdup(root, "filter_rules_file", NULL);

    /* Backend mapping */
    SAFE_FREE(cfg->backends_file);
    cfg->backends_file   = json_strdup(root, "backends_file", NULL);
    SAFE_FREE(cfg->user_backend_map_file);
    cfg->user_backend_map_file = json_strdup(root, "user_backend_map_file", NULL);

    /* Terminal parser */
    SAFE_FREE(cfg->default_prompt_pattern);
    cfg->default_prompt_pattern = json_strdup(root, "default_prompt_pattern",
                                               "[$#>] $");
    cfg->terminal_parser_enabled = json_bool_val(root, "terminal_parser_enabled",
                                                  true);

    return 0;
}

int config_load(const char *path, proxy_config_t *out)
{
    json_t *root;
    int rc;

    if (!path || !out)
        return -1;

    /* Set defaults first */
    config_set_defaults(out);

    rc = load_json_file(path, &root);
    if (rc != 0) {
        log_warn("could not load config file '%s', using defaults", path);
        return 0;  /* not fatal: use defaults */
    }

    rc = parse_proxy_config(root, out);
    json_decref(root);

    if (rc != 0) {
        log_error("failed to parse config file '%s'", path);
        return -1;
    }

    log_info("config loaded from '%s'", path);
    return 0;
}

int config_reload(const char *path, proxy_config_t *out)
{
    /* For now, reload is the same as load */
    return config_load(path, out);
}

void config_free(proxy_config_t *cfg)
{
    if (!cfg)
        return;

    SAFE_FREE(cfg->listen_address);
    SAFE_FREE(cfg->host_key_file);
    SAFE_FREE(cfg->rsa_key_file);
    SAFE_FREE(cfg->ecdsa_key_file);
    SAFE_FREE(cfg->ed25519_key_file);
    SAFE_FREE(cfg->dsa_key_file);
    SAFE_FREE(cfg->log_file);
    SAFE_FREE(cfg->audit_log_file);
    SAFE_FREE(cfg->rpc_auth_url);
    SAFE_FREE(cfg->rpc_config_url);
    SAFE_FREE(cfg->rpc_api_key);
    SAFE_FREE(cfg->web_bind_address);
    SAFE_FREE(cfg->web_static_dir);
    SAFE_FREE(cfg->ipc_socket_path);
    SAFE_FREE(cfg->filter_rules_file);
    SAFE_FREE(cfg->backends_file);
    SAFE_FREE(cfg->user_backend_map_file);
    SAFE_FREE(cfg->default_prompt_pattern);

    memset(cfg, 0, sizeof(*cfg));
}

/* ================================================================
 * Backend config loading
 * ================================================================ */

static void backend_config_clear(backend_config_t *be)
{
    if (!be) return;
    SAFE_FREE(be->name);
    SAFE_FREE(be->host);
    SAFE_FREE(be->auth_type);
    SAFE_FREE(be->username);
    SAFE_FREE(be->password);
    SAFE_FREE(be->private_key_file);
    SAFE_FREE(be->private_key_passphrase);
    SAFE_FREE(be->pty_term);
    memset(be, 0, sizeof(*be));
}

static int parse_backend(json_t *obj, backend_config_t *be)
{
    if (!json_is_object(obj))
        return -1;

    memset(be, 0, sizeof(*be));

    be->name         = json_strdup(obj, "name", NULL);
    be->host         = json_strdup(obj, "host", "127.0.0.1");
    be->port         = json_int_val(obj, "port", 22);
    be->auth_type    = json_strdup(obj, "auth_type", "password");
    be->username     = json_strdup(obj, "username", "root");
    be->password     = json_strdup(obj, "password", NULL);
    be->private_key_file = json_strdup(obj, "private_key_file", NULL);
    be->private_key_passphrase = json_strdup(obj, "private_key_passphrase", NULL);
    be->connect_timeout_sec = json_int_val(obj, "connect_timeout_sec", 10);
    be->channel_timeout_sec = json_int_val(obj, "channel_timeout_sec", 30);
    be->enable_pty   = json_bool_val(obj, "enable_pty", true);
    be->pty_term     = json_strdup(obj, "pty_term", "xterm-256color");
    be->log_commands = json_bool_val(obj, "log_commands", true);

    if (!be->name || !be->host) {
        log_error("backend config missing required 'name' or 'host'");
        backend_config_clear(be);
        return -1;
    }

    return 0;
}

int backends_load(const char *path, backend_config_t ***out, int *count)
{
    json_t *root;
    int     i, n;
    backend_config_t **result;

    if (!path || !out || !count)
        return -1;

    *out = NULL;
    *count = 0;

    if (load_json_file(path, &root) != 0)
        return -1;

    if (!json_is_array(root)) {
        log_error("backends file '%s' must contain a JSON array", path);
        json_decref(root);
        return -1;
    }

    n = (int)json_array_size(root);
    if (n == 0) {
        json_decref(root);
        return 0;
    }

    result = calloc((size_t)n, sizeof(backend_config_t *));
    if (!result) {
        json_decref(root);
        return -1;
    }

    for (i = 0; i < n; i++) {
        json_t *elem = json_array_get(root, i);
        result[i] = calloc(1, sizeof(backend_config_t));
        if (!result[i] || parse_backend(elem, result[i]) != 0) {
            log_error("failed to parse backend entry %d", i);
            backends_free(result, i + 1);
            json_decref(root);
            return -1;
        }
    }

    json_decref(root);

    *out = result;
    *count = n;
    log_info("loaded %d backend configurations from '%s'", n, path);
    return 0;
}

void backends_free(backend_config_t **backends, int count)
{
    int i;
    if (!backends)
        return;
    for (i = 0; i < count; i++) {
        backend_config_clear(backends[i]);
        free(backends[i]);
    }
    free(backends);
}

backend_config_t *backend_find_by_name(backend_config_t **list, int count,
                                        const char *name)
{
    int i;
    if (!list || !name)
        return NULL;
    for (i = 0; i < count; i++) {
        if (list[i] && list[i]->name &&
            strcmp(list[i]->name, name) == 0) {
            return list[i];
        }
    }
    return NULL;
}

/* ================================================================
 * Filter rules loading (placeholder -- full impl in filter_engine.c)
 * ================================================================ */

int filter_rules_load(const char *path, struct filter_rule ***out, int *count)
{
    /* The full implementation is in filter_engine.c.
     * This stub exists so config.c can compile standalone. */
    (void)path;
    (void)out;
    (void)count;
    log_debug("filter_rules_load stub called");
    *out = NULL;
    *count = 0;
    return 0;
}

void filter_rules_free(struct filter_rule **rules, int count)
{
    (void)rules;
    (void)count;
}
