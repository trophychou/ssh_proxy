/**
 * ssh_proxy.h - Top-level SSH proxy server orchestrator
 *
 * Manages the event loop, accepts incoming SSH connections,
 * and coordinates session lifecycle.
 */
#ifndef SSH_PROXY_H
#define SSH_PROXY_H

#include "common.h"
#include "config.h"
#include "thread_pool.h"
#include <pthread.h>
#include <event2/event.h>

/* Opaque forward declarations for libssh types */
typedef struct ssh_bind_struct    *ssh_bind;
typedef struct ssh_session_struct *ssh_session;
typedef struct ssh_event_struct   *ssh_event_t;
struct event_base;

/* Forward declarations */
struct proxy_session;
struct filter_rule;

/* ================================================================
 * Shared statistics (shared memory region for web process)
 * ================================================================ */

typedef struct {
    atomic_uint_fast64_t  total_bytes_in;
    atomic_uint_fast64_t  total_bytes_out;
    atomic_uint           active_sessions;
    atomic_uint           total_sessions_since_start;
    atomic_uint_fast64_t  commands_processed;
    atomic_uint_fast64_t  commands_blocked;
    time_t                last_update;
} shared_stats_t;

/* ================================================================
 * SSH proxy server main structure
 * ================================================================ */

typedef struct ssh_proxy_server {
    proxy_config_t       config;

    /* libssh server bind */
    ssh_bind             sshbind;
    int                  listen_fd;           /* listen socket fd */

    /* libevent */
    struct event_base   *evbase;
    struct event        *listen_event;
    struct event        *signal_event;
    struct event        *timer_event;
    ssh_event_t          ssh_ev;           /* libssh event wrapper */

    /* Thread pool for CPU-intensive work */
    thread_pool_t       *thread_pool;

    /* Session tracking (doubly-linked list) */
    struct proxy_session *sessions_head;
    struct proxy_session *sessions_tail;
    pthread_mutex_t       sessions_lock;
    atomic_int            active_sessions;
    atomic_uint           total_sessions;

    /* Filter engine */
    struct filter_rule  **rules;
    int                   num_rules;
    int                   rules_capacity;
    pthread_rwlock_t      rules_lock;

    /* Backend configurations */
    backend_config_t    **backends;
    int                   num_backends;
    pthread_rwlock_t      backends_lock;

    /* IPC server */
    int                   ipc_server_fd;
    struct event         *ipc_accept_ev;

    /* RPC client (opaque handle, lazy init) */
    void                 *rpc_handle;

    /* Audit file */
    FILE                 *audit_fp;
    pthread_mutex_t       audit_lock;

    /* Shared memory for statistics */
    shared_stats_t       *shm_stats;
    int                   shm_fd;

    /* Running flag */
    atomic_bool           running;

    /* Process type: true for main proxy, false for web server */
    bool                  is_proxy_process;
} ssh_proxy_server_t;

/* ================================================================
 * Public API
 * ================================================================ */

/**
 * Initialize the SSH proxy server. Sets up libssh server bind,
 * libevent event base, thread pool, IPC server socket, and config.
 * Returns 0 on success, -1 on failure.
 */
int ssh_proxy_init(ssh_proxy_server_t *srv, const proxy_config_t *cfg);

/**
 * Start the proxy: begin accepting connections and run the event loop.
 * Returns only when the server is stopped.
 */
int ssh_proxy_run(ssh_proxy_server_t *srv);

/**
 * Signal the proxy to stop gracefully. Closes the listen socket,
 * stops accepting new connections, and begins tearing down sessions.
 */
void ssh_proxy_stop(ssh_proxy_server_t *srv);

/**
 * Register a new session in the global session list.
 */
void ssh_proxy_register_session(ssh_proxy_server_t *srv,
                                 struct proxy_session *session);

/**
 * Unregister and destroy a session.
 */
void ssh_proxy_unregister_session(ssh_proxy_server_t *srv,
                                   struct proxy_session *session);

/**
 * Get global server statistics as a JSON object.
 * Caller must json_decref() the result.
 */
void *ssh_proxy_get_stats_json(ssh_proxy_server_t *srv);

/**
 * Find a session by its UUID string. Returns NULL if not found.
 * Caller must hold sessions_lock or this must be called from the
 * event-loop thread.
 */
struct proxy_session *ssh_proxy_find_session(ssh_proxy_server_t *srv,
                                              const char *session_id);

/**
 * Resolve which backend a user should be connected to.
 * Returns the backend config or NULL.
 */
backend_config_t *ssh_proxy_resolve_backend(ssh_proxy_server_t *srv,
                                             const char *username);

/**
 * Callback for libevent when a session fd has I/O events.
 * Calls ssh_event_dopoll to process pending SSH protocol data.
 */
void on_session_io_cb(evutil_socket_t fd, short event, void *arg);

#endif /* SSH_PROXY_H */
