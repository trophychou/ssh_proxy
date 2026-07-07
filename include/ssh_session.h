/**
 * ssh_session.h - Per-client SSH session lifecycle management
 */
#ifndef SSH_SESSION_H
#define SSH_SESSION_H

#include "common.h"
#include "config.h"
#include <pthread.h>

/* Forward declarations */
struct ssh_proxy_server;
struct ssh_channel_bridge;
struct terminal_parser;

/* Opaque libssh types */
typedef struct ssh_session_struct *ssh_session;
typedef struct ssh_channel_struct *ssh_channel;

/* ================================================================
 * Proxy session structure
 * ================================================================ */

typedef struct proxy_session {
    char                session_id[SESSION_ID_LEN];   /* UUID */
    session_state_t     state;

    /* Client side */
    ssh_session         client_ssh;          /* libssh server session */
    int                 client_fd;
    char               *client_ip;
    uint16_t            client_port;
    char               *client_username;     /* set after auth */
    char               *client_auth_method;  /* "password" or "publickey" */

    /* Backend side */
    ssh_session         backend_ssh;         /* libssh client session */
    backend_config_t   *backend;
    char               *backend_username;
    char               *backend_password;    /* will be cleared after use */
    void               *backend_privkey;     /* ssh_key, opaque */

    /* Channels (singly-linked list) */
    struct ssh_channel_bridge *channels;
    int                 num_channels;
    pthread_mutex_t     channels_lock;

    /* Statistics */
    time_t              connected_at;
    time_t              last_activity;
    atomic_uint_fast64_t bytes_client_in;
    atomic_uint_fast64_t bytes_client_out;
    atomic_uint_fast64_t bytes_backend_in;
    atomic_uint_fast64_t bytes_backend_out;
    atomic_uint          commands_processed;
    atomic_uint          commands_blocked;

    /* Timer for idle timeout */
    struct event        *timeout_ev;

    /* Back-pointer to server */
    struct ssh_proxy_server *server;

    /* Doubly-linked list pointers */
    struct proxy_session *next;
    struct proxy_session *prev;
} proxy_session_t;

/* ================================================================
 * Session lifecycle API
 * ================================================================ */

/**
 * Create a new proxy session for an accepted client connection.
 * Takes ownership of the file descriptor.
 */
proxy_session_t *session_create(struct ssh_proxy_server *srv,
                                 int fd, const char *ip, uint16_t port);

/**
 * Create a session from an already-accepted SSH session (libssh 0.10+).
 * The ssh_session is already authenticated/handshaked by ssh_bind_accept.
 */
proxy_session_t *session_create_from_ssh(struct ssh_proxy_server *srv,
                                          ssh_session client_ssh);

/**
 * Destroy a session and free all resources. Disconnects from
 * both client and backend.
 */
void session_destroy(proxy_session_t *s);

/**
 * Set the session state and log the transition.
 */
void session_set_state(proxy_session_t *s, session_state_t new_state);

/**
 * Initiate connection to the backend SSH server for this session.
 * Called after client authentication succeeds.
 * Returns 0 on success, -1 on failure.
 */
int session_connect_backend(proxy_session_t *s);

/**
 * Update the last activity timestamp (used for idle timeout).
 */
void session_update_activity(proxy_session_t *s);

/**
 * Generate a UUID for a session.
 */
void session_generate_id(char buf[SESSION_ID_LEN]);

/**
 * Serialize session info to a JSON string. Caller must free.
 */
char *session_to_json(const proxy_session_t *s);

/**
 * Kill a session forcefully. Marks it for cleanup.
 */
void session_kill(proxy_session_t *s);

/**
 * Send a message to the client's terminal (used for filter warnings).
 */
int session_send_client_message(proxy_session_t *s, const char *message);

#endif /* SSH_SESSION_H */
