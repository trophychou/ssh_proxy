/**
 * auth.c - Authentication and credential management
 *
 * Implements client authentication callbacks for libssh and manages
 * backend credential retrieval (local config or RPC).
 */
#include "auth.h"
#include "ssh_session.h"
#include "ssh_proxy.h"
#include "rpc_client.h"
#include "logger.h"

#include <libssh/libssh.h>
#include <libssh/server.h>
#include <string.h>
#include <time.h>

/* ================================================================
 * Authentication cache
 * ================================================================ */

static auth_cache_entry_t g_auth_cache[AUTH_CACHE_SIZE];
static pthread_mutex_t    g_auth_cache_lock = PTHREAD_MUTEX_INITIALIZER;

/* ================================================================
 * libssh auth callbacks
 * ================================================================ */

int srv_auth_methods_cb(ssh_session session, const char *user, void *userdata)
{
    proxy_session_t *s = (proxy_session_t *)userdata;

    UNUSED(user);

    if (!s)
        return 0;

    log_debug("session %s: auth methods query for user '%s'",
              s->session_id, user ? user : "(null)");

    /* Advertise supported auth methods */
    int methods = SSH_AUTH_METHOD_PASSWORD | SSH_AUTH_METHOD_PUBLICKEY;

    ssh_set_auth_methods(session, methods);

    session_set_state(s, SESSION_AUTH_CLIENT);
    return methods;
}

int srv_auth_password_cb(ssh_session session, const char *user,
                          const char *password, void *userdata)
{
    proxy_session_t *s = (proxy_session_t *)userdata;
    ssh_proxy_server_t *srv = s ? s->server : NULL;

    UNUSED(session);

    if (!s || !user || !password) {
        return SSH_AUTH_DENIED;
    }

    log_info("session %s: password auth attempt for user '%s' from %s",
             s->session_id, user, s->client_ip);

    /* Step 1: Verify the client credentials */
    auth_result_t result = auth_verify_client(srv, user, password, s->client_ip);

    if (result != AUTH_OK) {
        log_warn("session %s: auth FAILED for user '%s' (result=%d)",
                 s->session_id, user, result);
        audit_log_write(s->session_id, s->client_ip, user, "-",
                        "AUTH_FAILED", "");
        return SSH_AUTH_DENIED;
    }

    /* Store client info */
    s->client_username = strdup(user);
    s->client_auth_method = strdup("password");

    /* Step 2: Resolve backend for this user */
    s->backend = ssh_proxy_resolve_backend(srv, user);
    if (!s->backend) {
        log_error("session %s: no backend found for user '%s'",
                  s->session_id, user);
        return SSH_AUTH_DENIED;
    }

    session_set_state(s, SESSION_RESOLVING_BACKEND);

    /* Step 3: Get backend credentials */
    char *be_user = NULL;
    char *be_pass = NULL;
    ssh_key be_key = NULL;

    int rc = auth_get_backend_credentials(srv, s->backend,
                                           &be_user, &be_pass, &be_key);
    if (rc != 0) {
        log_error("session %s: failed to get backend credentials",
                  s->session_id);
        return SSH_AUTH_DENIED;
    }

    s->backend_username = be_user;
    s->backend_password = be_pass;
    s->backend_privkey = be_key;

    /* Step 4: Connect to backend (this happens asynchronously in the
     * event loop after auth success is returned) */
    session_set_state(s, SESSION_CONNECTING_BACKEND);

    /* The backend connection is initiated by the channel open callbacks
     * after the client authenticates. We can also do it here. */
    if (session_connect_backend(s) != 0) {
        log_error("session %s: failed to connect to backend", s->session_id);
        return SSH_AUTH_DENIED;
    }

    log_info("session %s: authentication SUCCESS for user '%s' (backend: %s)",
             s->session_id, user, s->backend->name);

    return SSH_AUTH_SUCCESS;
}

int srv_auth_pubkey_cb(ssh_session session, const char *user,
                        ssh_key pubkey, char signature_state,
                        void *userdata)
{
    proxy_session_t *s = (proxy_session_t *)userdata;
    ssh_proxy_server_t *srv = s ? s->server : NULL;

    UNUSED(session);

    if (!s || !user || !pubkey) {
        return SSH_AUTH_DENIED;
    }

    log_debug("session %s: pubkey auth attempt for user '%s' (sig_state=%d)",
              s->session_id, user, (int)signature_state);

    /* Check signature state */
    if (signature_state == SSH_PUBLICKEY_STATE_NONE) {
        /* Client is asking if this key is acceptable */
        /* We need to check if we know about this key */
        return SSH_AUTH_SUCCESS;  /* Accept for verification */
    }

    if (signature_state == SSH_PUBLICKEY_STATE_VALID) {
        /* Key has been verified */

        /* Verify the client's public key */
        auth_result_t result = auth_verify_client_pubkey(srv, user,
                                                          pubkey, s->client_ip);
        if (result != AUTH_OK) {
            log_warn("session %s: pubkey auth FAILED for user '%s'",
                     s->session_id, user);
            return SSH_AUTH_DENIED;
        }

        /* Store client info */
        s->client_username = strdup(user);
        s->client_auth_method = strdup("publickey");

        /* Resolve backend */
        s->backend = ssh_proxy_resolve_backend(srv, user);
        if (!s->backend) {
            log_error("session %s: no backend found for user '%s'",
                      s->session_id, user);
            return SSH_AUTH_DENIED;
        }

        /* Get backend credentials */
        char *be_user = NULL;
        char *be_pass = NULL;
        ssh_key be_key = NULL;

        int rc = auth_get_backend_credentials(srv, s->backend,
                                               &be_user, &be_pass, &be_key);
        if (rc != 0) {
            log_error("session %s: failed to get backend credentials",
                      s->session_id);
            return SSH_AUTH_DENIED;
        }

        s->backend_username = be_user;
        s->backend_password = be_pass;
        s->backend_privkey = be_key;

        /* Connect to backend */
        if (session_connect_backend(s) != 0) {
            log_error("session %s: failed to connect to backend",
                      s->session_id);
            return SSH_AUTH_DENIED;
        }

        log_info("session %s: pubkey auth SUCCESS for user '%s' (backend: %s)",
                 s->session_id, user, s->backend->name);

        return SSH_AUTH_SUCCESS;
    }

    return SSH_AUTH_DENIED;
}

char *srv_auth_banner_cb(ssh_session session, void *userdata)
{
    UNUSED(session);
    UNUSED(userdata);

    return strdup("SSH Proxy Server " SSH_PROXY_VERSION "\r\n"
                  "All connections and commands are monitored and logged.\r\n");
}

/* ================================================================
 * Client verification
 * ================================================================ */

int auth_init(ssh_proxy_server_t *srv)
{
    UNUSED(srv);

    /* Clear auth cache */
    memset(g_auth_cache, 0, sizeof(g_auth_cache));

    log_debug("auth subsystem initialized");
    return 0;
}

auth_result_t auth_verify_client(ssh_proxy_server_t *srv,
                                  const char *user,
                                  const char *password,
                                  const char *client_ip)
{
    UNUSED(client_ip);

    if (!user || !password)
        return AUTH_FAIL_INVALID_CREDS;

    /* If RPC auth URL is configured, call external auth service */
    if (srv && srv->config.rpc_auth_url) {
        rpc_client_t *rpc = (rpc_client_t *)srv->rpc_handle;
        if (rpc) {
            /* Build auth request JSON */
            char req[1024];
            snprintf(req, sizeof(req),
                     "{\"user\":\"%s\",\"password\":\"%s\",\"client_ip\":\"%s\"}",
                     user, password, client_ip ? client_ip : "");

            char *resp = rpc_client_post(rpc, "/verify", req);
            if (resp) {
                /* Parse response; for simplicity, check if it contains "ok":true */
                if (strstr(resp, "\"ok\":true") || strstr(resp, "\"ok\": true")) {
                    free(resp);
                    return AUTH_OK;
                }
                free(resp);
                return AUTH_FAIL_INVALID_CREDS;
            }
            return AUTH_FAIL_RPC_TIMEOUT;
        }
    }

    /* Local verification: for development, accept any non-empty credentials.
     * In production, this should check against a local user database. */
    if (strlen(user) > 0 && strlen(password) > 0) {
        return AUTH_OK;
    }

    return AUTH_FAIL_INVALID_CREDS;
}

auth_result_t auth_verify_client_pubkey(ssh_proxy_server_t *srv,
                                         const char *user,
                                         ssh_key pubkey,
                                         const char *client_ip)
{
    UNUSED(srv);
    UNUSED(pubkey);
    UNUSED(client_ip);

    if (!user)
        return AUTH_FAIL_INVALID_CREDS;

    /* For now, accept all public keys.
     * Production implementation would verify against authorized_keys. */
    return AUTH_OK;
}

/* ================================================================
 * Backend credential retrieval
 * ================================================================ */

int auth_get_backend_credentials(ssh_proxy_server_t *srv,
                                  backend_config_t *backend,
                                  char **username,
                                  char **password,
                                  ssh_key *key)
{
    if (!srv || !backend || !username || !password || !key)
        return -1;

    *username = NULL;
    *password = NULL;
    *key = NULL;

    /* Check cache first */
    pthread_mutex_lock(&g_auth_cache_lock);
    for (int i = 0; i < AUTH_CACHE_SIZE; i++) {
        if (g_auth_cache[i].backend_name &&
            strcmp(g_auth_cache[i].backend_name, backend->name) == 0) {
            /* Check TTL */
            if (time(NULL) - g_auth_cache[i].cached_at < AUTH_CACHE_TTL) {
                log_debug("auth cache hit for backend '%s'", backend->name);
                *username = strdup(g_auth_cache[i].username);
                *password = g_auth_cache[i].password ?
                            strdup(g_auth_cache[i].password) : NULL;
                pthread_mutex_unlock(&g_auth_cache_lock);
                return 0;
            }
        }
    }
    pthread_mutex_unlock(&g_auth_cache_lock);

    /* Use local config credentials */
    if (backend->password && strlen(backend->password) > 0) {
        *username = strdup(backend->username);
        *password = strdup(backend->password);

        /* Store in cache */
        pthread_mutex_lock(&g_auth_cache_lock);
        static int cache_idx = 0;
        int idx = cache_idx;
        cache_idx = (cache_idx + 1) % AUTH_CACHE_SIZE;

        SAFE_FREE(g_auth_cache[idx].backend_name);
        SAFE_FREE(g_auth_cache[idx].username);
        SAFE_FREE(g_auth_cache[idx].password);
        SAFE_FREE(g_auth_cache[idx].key_data);

        g_auth_cache[idx].backend_name = strdup(backend->name);
        g_auth_cache[idx].username = strdup(backend->username);
        g_auth_cache[idx].password = strdup(backend->password);
        g_auth_cache[idx].cached_at = time(NULL);
        pthread_mutex_unlock(&g_auth_cache_lock);

        return 0;
    }

    /* Use public key file */
    if (backend->private_key_file) {
        ssh_key tmp_key;
        int rc = ssh_pki_import_privkey_file(backend->private_key_file,
                                              backend->private_key_passphrase,
                                              NULL, NULL, &tmp_key);
        if (rc == SSH_OK) {
            *username = strdup(backend->username);
            *key = tmp_key;
            return 0;
        }
        log_error("failed to import private key from '%s': %s",
                  backend->private_key_file, "ssh_pki_import_privkey_file error");
    }

    /* Try RPC if configured */
    if (srv->config.rpc_auth_url && strcmp(backend->auth_type, "rpc") == 0) {
        rpc_client_t *rpc = (rpc_client_t *)srv->rpc_handle;
        if (rpc) {
            char req[512];
            snprintf(req, sizeof(req),
                     "{\"backend\":\"%s\",\"user\":\"%s\"}",
                     backend->name, backend->username);

            char *resp = rpc_client_post(rpc, "/get_credentials", req);
            if (resp) {
                /* Extract username, password from JSON response.
                 * Simple string-based extraction for now. */
                char *u = strstr(resp, "\"username\"");
                char *p = strstr(resp, "\"password\"");

                if (u) {
                    u = strchr(u, ':');
                    if (u) {
                        u = strchr(u, '"');
                        if (u) {
                            u++;
                            char *ue = strchr(u, '"');
                            if (ue) *ue = '\0';
                            *username = strdup(u);
                        }
                    }
                }
                if (p) {
                    p = strchr(p, ':');
                    if (p) {
                        p = strchr(p, '"');
                        if (p) {
                            p++;
                            char *pe = strchr(p, '"');
                            if (pe) *pe = '\0';
                            *password = strdup(p);
                        }
                    }
                }
                free(resp);

                if (*username) {
                    return 0;
                }
            }
            return AUTH_FAIL_RPC_TIMEOUT;
        }
    }

    log_error("no credentials available for backend '%s'", backend->name);
    return -1;
}

void auth_clear_credentials(char *password, ssh_key key)
{
    if (password) {
        memset(password, 0, strlen(password));
        free(password);
    }
    if (key) {
        ssh_key_free(key);
    }
}
