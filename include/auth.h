/**
 * auth.h - Authentication and credential management
 *
 * Handles client authentication (password, publickey) and backend
 * credential management (local config or RPC lookup).
 */
#ifndef AUTH_H
#define AUTH_H

#include "common.h"
#include "config.h"

/* Forward declarations */
struct ssh_proxy_server;
struct proxy_session;

/* Opaque libssh types */
typedef struct ssh_session_struct *ssh_session;
typedef struct ssh_key_struct     *ssh_key;

/* ================================================================
 * Credential caching
 * ================================================================ */

typedef struct {
    char     *backend_name;
    char     *username;
    char     *password;          /* encrypted in memory if possible */
    char     *key_data;
    time_t    cached_at;
} auth_cache_entry_t;

/* ================================================================
 * Public API
 * ================================================================ */

/**
 * Initialize the authentication subsystem.
 */
int auth_init(struct ssh_proxy_server *srv);

/**
 * Verify a client password. May call out to RPC service.
 */
auth_result_t auth_verify_client(struct ssh_proxy_server *srv,
                                  const char *user,
                                  const char *password,
                                  const char *client_ip);

/**
 * Verify a client public key. May call out to RPC service.
 */
auth_result_t auth_verify_client_pubkey(struct ssh_proxy_server *srv,
                                         const char *user,
                                         ssh_key pubkey,
                                         const char *client_ip);

/**
 * Retrieve backend credentials. Checks local config first,
 * then falls back to RPC service if configured.
 *
 * Returns 0 on success. *username and *password (or *key) are
 * allocated and must be freed by the caller.
 */
int auth_get_backend_credentials(struct ssh_proxy_server *srv,
                                  backend_config_t *backend,
                                  char **username,
                                  char **password,
                                  ssh_key *key);

/**
 * Clear sensitive data from a credential cache entry.
 */
void auth_clear_credentials(char *password, ssh_key key);

/* ================================================================
 * libssh authentication callbacks
 * ================================================================ */

/**
 * Called by libssh to determine which auth methods are allowed.
 * Returns a bitmask of SSH_AUTH_METHOD_* values.
 */
int srv_auth_methods_cb(ssh_session session, const char *user, void *userdata);

/**
 * Called by libssh when a client attempts password authentication.
 */
int srv_auth_password_cb(ssh_session session, const char *user,
                          const char *password, void *userdata);

/**
 * Called by libssh when a client attempts publickey authentication.
 */
int srv_auth_pubkey_cb(ssh_session session, const char *user,
                        ssh_key pubkey, char signature_state,
                        void *userdata);

/**
 * Called by libssh to provide a banner to the client.
 */
char *srv_auth_banner_cb(ssh_session session, void *userdata);

#endif /* AUTH_H */
