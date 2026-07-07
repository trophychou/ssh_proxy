/**
 * ssh_session.c - Per-client SSH session lifecycle management
 *
 * Manages the complete lifecycle of a proxy session: from client
 * connection acceptance through authentication, backend connection,
 * channel bridging, to session teardown.
 */
#include "ssh_session.h"
#include "ssh_channel.h"
#include "ssh_proxy.h"
#include "auth.h"
#include "logger.h"
#include "terminal_parser.h"
#include "filter_engine.h"

#include <libssh/libssh.h>
#include <libssh/server.h>
#include <libssh/callbacks.h>
#include <event2/event.h>
#include <event2/buffer.h>
#include <unistd.h>
#include <string.h>
#include <time.h>

/* libssh 0.10+ uses ssh_bind_accept_fd instead of ssh_set_fd.
 * Ubuntu 22.04+ ships libssh 0.10+, so default to new API on Linux. */
#if defined(__linux__) || defined(PLATFORM_LINUX)
  #define HAVE_SSH_BIND_ACCEPT_FD 1
#endif

/* ================================================================
 * Forward declarations
 * ================================================================ */

static void session_timeout_cb(evutil_socket_t fd, short event, void *arg);
static void on_command_from_client(terminal_parser_t *tp,
                                    const char *command, void *userdata);

/* ================================================================
 * SSH server callbacks (set at runtime via ssh_callbacks_init)
 * ================================================================ */

/* ================================================================
 * UUID generation
 * ================================================================ */

void session_generate_id(char buf[SESSION_ID_LEN])
{
    /* Simple UUID v4 style generation using random bytes */
    static const char hex[] = "0123456789abcdef";
    int i;

    for (i = 0; i < 36; i++) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            buf[i] = '-';
        } else if (i == 14) {
            buf[i] = '4';  /* UUID version 4 */
        } else if (i == 19) {
            buf[i] = hex[(rand() % 4) + 8];  /* variant bits: 8, 9, a, b */
        } else {
            buf[i] = hex[rand() % 16];
        }
    }
    buf[36] = '\0';
}

/* ================================================================
 * Session creation
 * ================================================================ */

proxy_session_t *session_create(ssh_proxy_server_t *srv,
                                 int fd, const char *ip, uint16_t port)
{
    proxy_session_t *s;

    s = calloc(1, sizeof(*s));
    if (!s)
        return NULL;

    session_generate_id(s->session_id);
    s->state = SESSION_NEW;
    s->client_fd = fd;
    s->client_ip = strdup(ip ? ip : "unknown");
    s->client_port = port;
    s->server = srv;
    s->connected_at = time(NULL);
    s->last_activity = s->connected_at;

    pthread_mutex_init(&s->channels_lock, NULL);

    /* Create libssh server session */
    s->client_ssh = ssh_new();
    if (!s->client_ssh) {
        log_error("ssh_new() failed for session %s", s->session_id);
        free(s->client_ip);
        free(s);
        return NULL;
    }

    /* Set non-blocking mode (libssh 0.10+ method) */
    ssh_set_blocking(s->client_ssh, 0);

    /* Set log verbosity */
    {
        int verbosity = 0;
        ssh_options_set(s->client_ssh, SSH_OPTIONS_LOG_VERBOSITY, &verbosity);
    }

    /* Accept the connection with the existing fd */
#if HAVE_SSH_BIND_ACCEPT_FD
    if (ssh_bind_accept_fd(srv->sshbind, s->client_ssh, fd) != SSH_OK) {
        log_error("ssh_bind_accept_fd() failed: %s",
                  ssh_get_error(s->client_ssh));
        ssh_free(s->client_ssh);
        s->client_ssh = NULL;
        free(s->client_ip);
        free(s);
        return NULL;
    }
#else
    ssh_set_fd(s->client_ssh, fd);
    ssh_options_set(s->client_ssh, SSH_OPTIONS_HOST, srv->config.listen_address);
#endif

    /* Set server callbacks with userdata embedded */
    {
        struct ssh_server_callbacks_struct cbs = {
            .userdata = s,
            .auth_password_function = srv_auth_password_cb,
            .auth_pubkey_function   = srv_auth_pubkey_cb,
            .auth_none_function     = NULL,
            .channel_open_request_session_function = NULL,
        };
        ssh_callbacks_init(&cbs);
        ssh_set_server_callbacks(s->client_ssh, &cbs);
    }

    /* Register with ssh_event */
    ssh_event_add_session(srv->ssh_ev, s->client_ssh);

    /* Start non-blocking SSH handshake */
    ssh_handle_key_exchange(s->client_ssh);

    s->state = SESSION_KE_CLIENT;

    /* Set idle timeout timer */
    if (srv->config.session_timeout_sec > 0) {
        s->timeout_ev = event_new(srv->evbase, -1, 0,
                                   session_timeout_cb, s);
        if (s->timeout_ev) {
            struct timeval tv = {
                .tv_sec = srv->config.session_timeout_sec,
                .tv_usec = 0
            };
            evtimer_add(s->timeout_ev, &tv);
        }
    }

    log_info("session %s created for %s:%d", s->session_id, ip, port);
    return s;
}

proxy_session_t *session_create_from_ssh(ssh_proxy_server_t *srv,
                                          ssh_session client_ssh)
{
    proxy_session_t *s;

    s = calloc(1, sizeof(*s));
    if (!s)
        return NULL;

    session_generate_id(s->session_id);
    s->state = SESSION_KE_CLIENT;
    s->client_ssh = client_ssh;
    s->client_fd = ssh_get_fd(client_ssh);
    s->client_ip = strdup("127.0.0.1");  /* Will be updated by caller */
    s->client_port = 0;
    s->server = srv;
    s->connected_at = time(NULL);
    s->last_activity = s->connected_at;

    pthread_mutex_init(&s->channels_lock, NULL);

    /* Set server callbacks */
    {
        struct ssh_server_callbacks_struct cbs = {
            .userdata = s,
            .auth_password_function = srv_auth_password_cb,
            .auth_pubkey_function   = srv_auth_pubkey_cb,
            .auth_none_function     = NULL,
            .channel_open_request_session_function = NULL,
        };
        ssh_callbacks_init(&cbs);
        ssh_set_server_callbacks(s->client_ssh, &cbs);
    }

    /* Register with ssh_event */
    ssh_event_add_session(srv->ssh_ev, s->client_ssh);

    /* Start SSH handshake */
    ssh_handle_key_exchange(s->client_ssh);

    /* Set idle timeout timer */
    if (srv->config.session_timeout_sec > 0) {
        s->timeout_ev = event_new(srv->evbase, -1, 0,
                                   session_timeout_cb, s);
        if (s->timeout_ev) {
            struct timeval tv = {
                .tv_sec = srv->config.session_timeout_sec,
                .tv_usec = 0
            };
            evtimer_add(s->timeout_ev, &tv);
        }
    }

    log_info("session %s created from ssh_bind_accept", s->session_id);
    return s;
}

/* ================================================================
 * Session destruction
 * ================================================================ */

void session_destroy(proxy_session_t *s)
{
    if (!s)
        return;

    log_info("session %s destroying (state=%d, user=%s)",
             s->session_id, s->state,
             s->client_username ? s->client_username : "(none)");

    /* Push session end event */
    if (s->server && s->server->shm_stats) {
        atomic_fetch_sub(&s->server->active_sessions, 1);
    }

    /* Destroy all channels */
    pthread_mutex_lock(&s->channels_lock);
    ssh_channel_bridge_t *cb = s->channels;
    while (cb) {
        ssh_channel_bridge_t *next = cb->next;
        channel_bridge_destroy(cb);
        cb = next;
    }
    s->channels = NULL;
    pthread_mutex_unlock(&s->channels_lock);

    /* Disconnect backend SSH */
    if (s->backend_ssh) {
        ssh_disconnect(s->backend_ssh);
        ssh_event_remove_session(s->server->ssh_ev, s->backend_ssh);
        ssh_free(s->backend_ssh);
        s->backend_ssh = NULL;
    }

    /* Disconnect client SSH */
    if (s->client_ssh) {
        ssh_disconnect(s->client_ssh);
        ssh_event_remove_session(s->server->ssh_ev, s->client_ssh);
        ssh_free(s->client_ssh);
        s->client_ssh = NULL;
    }

    /* Cancel timer */
    if (s->timeout_ev) {
        event_del(s->timeout_ev);
        event_free(s->timeout_ev);
        s->timeout_ev = NULL;
    }

    /* Clear sensitive data */
    if (s->backend_password) {
        memset(s->backend_password, 0, strlen(s->backend_password));
        free(s->backend_password);
    }

    /* Free strings */
    SAFE_FREE(s->client_ip);
    SAFE_FREE(s->client_username);
    SAFE_FREE(s->client_auth_method);
    SAFE_FREE(s->backend_username);

    pthread_mutex_destroy(&s->channels_lock);

    free(s);
}

void session_kill(proxy_session_t *s)
{
    if (!s)
        return;

    log_info("session %s killed", s->session_id);
    s->state = SESSION_CLOSING;

    /* Send a message to the client if possible */
    session_send_client_message(s, "\r\nSession terminated by administrator.\r\n");

    /* Unregister from server */
    if (s->server) {
        ssh_proxy_unregister_session(s->server, s);
    }

    session_destroy(s);
}

/* ================================================================
 * Session state management
 * ================================================================ */

void session_set_state(proxy_session_t *s, session_state_t new_state)
{
    static const char *state_names[] = {
        "NEW", "KE_CLIENT", "AUTH_CLIENT", "RESOLVING_BACKEND",
        "CONNECTING_BACKEND", "AUTH_BACKEND", "ACTIVE",
        "CLOSING", "CLOSED"
    };

    const char *old_name = (s->state <= SESSION_CLOSED) ?
                           state_names[s->state] : "UNKNOWN";
    const char *new_name = (new_state <= SESSION_CLOSED) ?
                           state_names[new_state] : "UNKNOWN";

    log_debug("session %s: %s -> %s", s->session_id, old_name, new_name);
    s->state = new_state;
}

void session_update_activity(proxy_session_t *s)
{
    if (!s)
        return;
    s->last_activity = time(NULL);

    /* Reset idle timer */
    if (s->timeout_ev && s->server->config.session_timeout_sec > 0) {
        struct timeval tv = {
            .tv_sec = s->server->config.session_timeout_sec,
            .tv_usec = 0
        };
        evtimer_add(s->timeout_ev, &tv);
    }
}

/* ================================================================
 * Backend connection
 * ================================================================ */

int session_connect_backend(proxy_session_t *s)
{
    ssh_proxy_server_t *srv = s->server;
    backend_config_t *be = s->backend;
    int rc;

    if (!be) {
        log_error("session %s: no backend configured", s->session_id);
        return -1;
    }

    session_set_state(s, SESSION_CONNECTING_BACKEND);

    /* Create SSH client session for backend */
    s->backend_ssh = ssh_new();
    if (!s->backend_ssh) {
        log_error("session %s: ssh_new() failed for backend", s->session_id);
        return -1;
    }

    /* Configure backend connection */
    ssh_options_set(s->backend_ssh, SSH_OPTIONS_HOST, be->host);
    ssh_options_set(s->backend_ssh, SSH_OPTIONS_PORT, &be->port);
    ssh_options_set(s->backend_ssh, SSH_OPTIONS_USER,
                    s->backend_username ? s->backend_username : be->username);
    ssh_options_set(s->backend_ssh, SSH_OPTIONS_TIMEOUT,
                    &be->connect_timeout_sec);
    ssh_set_blocking(s->backend_ssh, 0);  /* non-blocking */

    /* Connect to backend (non-blocking) */
    rc = ssh_connect(s->backend_ssh);
    if (rc != SSH_OK && rc != SSH_AGAIN) {
        log_error("session %s: backend connect failed to %s:%d: %s",
                  s->session_id, be->host, be->port,
                  ssh_get_error(s->backend_ssh));
        ssh_free(s->backend_ssh);
        s->backend_ssh = NULL;
        return -1;
    }

    /* Authenticate to backend */
    session_set_state(s, SESSION_AUTH_BACKEND);

    if (strcmp(be->auth_type, "password") == 0 || be->password) {
        const char *pass = s->backend_password ? s->backend_password : be->password;
        if (pass) {
            rc = ssh_userauth_password(s->backend_ssh, NULL, pass);
            if (rc != SSH_AUTH_SUCCESS && rc != SSH_AUTH_AGAIN) {
                log_error("session %s: backend password auth failed: %s",
                          s->session_id, ssh_get_error(s->backend_ssh));
                return -1;
            }
        }
    } else if (strcmp(be->auth_type, "publickey") == 0) {
        /* Try various key methods */
        rc = ssh_userauth_publickey_auto(s->backend_ssh, NULL, NULL);
        if (rc != SSH_AUTH_SUCCESS && rc != SSH_AUTH_AGAIN) {
            log_error("session %s: backend publickey auth failed: %s",
                      s->session_id, ssh_get_error(s->backend_ssh));
            return -1;
        }
    }

    /* Register backend session with event loop */
    ssh_event_add_session(srv->ssh_ev, s->backend_ssh);

    /* Session is now active (channels opened on demand) */
    session_set_state(s, SESSION_ACTIVE);

    log_info("session %s: connected to backend %s:%d as %s",
             s->session_id, be->host, be->port,
             s->backend_username ? s->backend_username : be->username);

    return 0;
}

/* ================================================================
 * Session to JSON
 * ================================================================ */

char *session_to_json(const proxy_session_t *s)
{
    char *result;
    char  state_str[32];

    if (!s)
        return NULL;

    switch (s->state) {
    case SESSION_NEW:               strcpy(state_str, "NEW"); break;
    case SESSION_KE_CLIENT:         strcpy(state_str, "KEY_EXCHANGE"); break;
    case SESSION_AUTH_CLIENT:       strcpy(state_str, "AUTHENTICATING"); break;
    case SESSION_CONNECTING_BACKEND: strcpy(state_str, "CONNECTING"); break;
    case SESSION_ACTIVE:            strcpy(state_str, "ACTIVE"); break;
    case SESSION_CLOSING:           strcpy(state_str, "CLOSING"); break;
    case SESSION_CLOSED:            strcpy(state_str, "CLOSED"); break;
    default:                        snprintf(state_str, sizeof(state_str),
                                              "UNKNOWN(%d)", s->state); break;
    }

    size_t size = 1024;
    result = malloc(size);
    if (!result)
        return NULL;

    snprintf(result, size,
             "{"
             "\"session_id\":\"%s\","
             "\"state\":\"%s\","
             "\"client_ip\":\"%s\","
             "\"client_port\":%u,"
             "\"client_username\":\"%s\","
             "\"auth_method\":\"%s\","
             "\"backend_name\":\"%s\","
             "\"backend_host\":\"%s\","
             "\"backend_username\":\"%s\","
             "\"num_channels\":%d,"
             "\"bytes_in\":%llu,"
             "\"bytes_out\":%llu,"
             "\"commands_processed\":%u,"
             "\"commands_blocked\":%u,"
             "\"connected_at\":%ld,"
             "\"last_activity\":%ld"
             "}",
             s->session_id,
             state_str,
             s->client_ip ? s->client_ip : "",
             s->client_port,
             s->client_username ? s->client_username : "",
             s->client_auth_method ? s->client_auth_method : "",
             s->backend ? (s->backend->name ? s->backend->name : "") : "",
             s->backend ? (s->backend->host ? s->backend->host : "") : "",
             s->backend_username ? s->backend_username : "",
             s->num_channels,
             (unsigned long long)atomic_load(&s->bytes_client_in),
             (unsigned long long)atomic_load(&s->bytes_client_out),
             (unsigned)atomic_load(&s->commands_processed),
             (unsigned)atomic_load(&s->commands_blocked),
             (long)s->connected_at,
             (long)s->last_activity);

    return result;
}

/* ================================================================
 * Client message sending
 * ================================================================ */

int session_send_client_message(proxy_session_t *s, const char *message)
{
    ssh_channel_bridge_t *cb;

    if (!s || !message)
        return -1;

    /* Find the first active shell/exec channel and write to it */
    pthread_mutex_lock(&s->channels_lock);
    for (cb = s->channels; cb; cb = cb->next) {
        if (cb->client_channel && cb->forward_enabled) {
            ssh_channel_write(cb->client_channel, message,
                              (uint32_t)strlen(message));
            break;
        }
    }
    pthread_mutex_unlock(&s->channels_lock);

    return 0;
}

/* ================================================================
 * Idle timeout callback
 * ================================================================ */

static void session_timeout_cb(evutil_socket_t fd, short event, void *arg)
{
    proxy_session_t *s = (proxy_session_t *)arg;

    UNUSED(fd);
    UNUSED(event);

    time_t now = time(NULL);
    time_t idle = now - s->last_activity;
    int timeout = s->server->config.session_timeout_sec;

    if (idle >= timeout) {
        log_info("session %s idle for %ld sec, timing out",
                 s->session_id, (long)idle);
        session_send_client_message(s,
            "\r\nSession timed out due to inactivity.\r\n");
        session_kill(s);
    } else {
        /* Reschedule timer for remaining time */
        struct timeval tv = { .tv_sec = timeout - (int)idle, .tv_usec = 0 };
        if (s->timeout_ev)
            evtimer_add(s->timeout_ev, &tv);
    }
}

/* ================================================================
 * Command callback from terminal parser
 * ================================================================ */

__attribute__((unused))
static void on_command_from_client(terminal_parser_t *tp,
                                    const char *command, void *userdata)
{
    ssh_channel_bridge_t *cb = (ssh_channel_bridge_t *)userdata;
    proxy_session_t *s = cb->session;
    ssh_proxy_server_t *srv = s->server;

    if (!command || strlen(command) == 0)
        return;

    log_debug("session %s: intercepted command: \"%s\"", s->session_id, command);

    /* Update stats */
    atomic_fetch_add(&s->commands_processed, 1);
    if (srv->shm_stats) {
        atomic_fetch_add(&srv->shm_stats->commands_processed, 1);
    }

    /* Check against filter rules */
    char *msg = NULL;
    filter_action_t action = filter_engine_check(srv, s, command, &msg);

    switch (action) {
    case FILTER_DENY:
        /* Block the command */
        log_warn("session %s: DENY command \"%s\" (rule message: %s)",
                 s->session_id, command, msg ? msg : "none");
        atomic_fetch_add(&s->commands_blocked, 1);
        if (srv->shm_stats) {
            atomic_fetch_add(&srv->shm_stats->commands_blocked, 1);
        }

        /* Notify client */
        if (msg) {
            char notify[1024];
            snprintf(notify, sizeof(notify),
                     "\r\n[SSH-PROXY] BLOCKED: %s\r\n", msg);
            session_send_client_message(s, notify);
        } else {
            session_send_client_message(s,
                "\r\n[SSH-PROXY] Command blocked by policy.\r\n");
        }

        /* Do NOT forward to backend */
        channel_bridge_set_forward_state(cb, false);
        break;

    case FILTER_WARN:
        log_warn("session %s: WARN command \"%s\" (rule message: %s)",
                 s->session_id, command, msg ? msg : "none");

        /* Send warning but allow the command */
        if (msg) {
            char notify[1024];
            snprintf(notify, sizeof(notify),
                     "\r\n[SSH-PROXY] WARNING: %s\r\n", msg);
            session_send_client_message(s, notify);
        }
        channel_bridge_set_forward_state(cb, true);
        break;

    case FILTER_LOG:
        /* Forward with logging */
        log_info("session %s: LOG command \"%s\"", s->session_id, command);
        channel_bridge_set_forward_state(cb, true);
        break;

    case FILTER_ALLOW:
    default:
        /* Forward normally */
        channel_bridge_set_forward_state(cb, true);
        break;
    }

    /* Write audit log */
    audit_log_write(s->session_id, s->client_ip,
                    s->client_username,
                    s->backend ? s->backend->name : "unknown",
                    command,
                    action == FILTER_DENY ? "DENY" :
                    action == FILTER_WARN ? "WARN" :
                    action == FILTER_LOG  ? "LOG"  : "ALLOW");

    SAFE_FREE(msg);
}
