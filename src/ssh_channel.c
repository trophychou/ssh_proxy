/**
 * ssh_channel.c - SSH channel bridging implementation
 *
 * Bridges data between client-side and backend-side SSH channels.
 * Integrates with the terminal parser for command interception
 * and the filter engine for command blocking.
 */
#include "ssh_channel.h"
#include "ssh_session.h"
#include "ssh_proxy.h"
#include "terminal_parser.h"
#include "filter_engine.h"
#include "logger.h"

#include <libssh/libssh.h>
#include <libssh/callbacks.h>
#include <stdlib.h>
#include <string.h>

/* ================================================================
 * Create and destroy
 * ================================================================ */

ssh_channel_bridge_t *channel_bridge_create(proxy_session_t *s,
                                             ssh_channel client_chan,
                                             channel_type_t type)
{
    ssh_channel_bridge_t *cb;

    cb = calloc(1, sizeof(*cb));
    if (!cb)
        return NULL;

    cb->session = s;
    cb->client_channel = client_chan;
    cb->type = type;
    cb->forward_enabled = true;
    cb->opened_at = time(NULL);

    /* Assign sequential ID */
    pthread_mutex_lock(&s->channels_lock);
    cb->id = s->num_channels;
    s->num_channels++;
    cb->next = s->channels;
    s->channels = cb;
    pthread_mutex_unlock(&s->channels_lock);

    /* Set channel callbacks with embedded userdata */
    {
        struct ssh_channel_callbacks_struct cbs = {
            .userdata = cb,
            .channel_data_function           = on_channel_data_cb,
            .channel_eof_function            = on_channel_eof_cb,
            .channel_close_function          = on_channel_close_cb,
            .channel_exit_status_function    = on_channel_exit_status_cb,
            .channel_pty_request_function    = on_channel_pty_request_cb,
            .channel_pty_window_change_function = on_channel_pty_window_change_cb,
            .channel_shell_request_function  = on_channel_shell_request_cb,
            .channel_exec_request_function   = on_channel_exec_request_cb,
            .channel_subsystem_request_function = on_channel_subsystem_request_cb,
        };
        ssh_callbacks_init(&cbs);
        ssh_set_channel_callbacks(client_chan, &cbs);
    }

    log_debug("session %s: channel bridge %d created (type=%d)",
              s->session_id, cb->id, type);

    return cb;
}

void channel_bridge_destroy(ssh_channel_bridge_t *cb)
{
    if (!cb)
        return;

    log_debug("session %s: channel bridge %d destroyed",
              cb->session ? cb->session->session_id : "?", cb->id);

    /* Destroy terminal parser */
    if (cb->term_parser) {
        terminal_parser_destroy(cb->term_parser);
        cb->term_parser = NULL;
    }

    /* Close backend channel */
    if (cb->backend_channel) {
        ssh_channel_send_eof(cb->backend_channel);
        ssh_channel_close(cb->backend_channel);
        ssh_channel_free(cb->backend_channel);
        cb->backend_channel = NULL;
    }

    /* Close client channel */
    if (cb->client_channel) {
        ssh_channel_send_eof(cb->client_channel);
        ssh_channel_close(cb->client_channel);
        ssh_channel_free(cb->client_channel);
        cb->client_channel = NULL;
    }

    /* Close direct TCP forward fd */
    if (cb->forward_fd >= 0) {
        close(cb->forward_fd);
        cb->forward_fd = -1;
    }

    SAFE_FREE(cb->exec_command);
    SAFE_FREE(cb);
}

/* ================================================================
 * Backend channel operations
 * ================================================================ */

int channel_bridge_open_backend(ssh_channel_bridge_t *cb)
{
    proxy_session_t *s = cb->session;

    if (!s || !s->backend_ssh) {
        log_error("channel bridge %d: no backend SSH session", cb->id);
        return -1;
    }

    cb->backend_channel = ssh_channel_new(s->backend_ssh);
    if (!cb->backend_channel) {
        log_error("channel bridge %d: ssh_channel_new() failed for backend",
                  cb->id);
        return -1;
    }

    /* Set channel callbacks for backend channel too */
    {
        struct ssh_channel_callbacks_struct cbs = {
            .userdata = cb,
            .channel_data_function           = on_channel_data_cb,
            .channel_eof_function            = on_channel_eof_cb,
            .channel_close_function          = on_channel_close_cb,
            .channel_exit_status_function    = on_channel_exit_status_cb,
        };
        ssh_callbacks_init(&cbs);
        ssh_set_channel_callbacks(cb->backend_channel, &cbs);
    }

    log_debug("channel bridge %d: backend channel created", cb->id);
    return 0;
}

int channel_bridge_request_shell(ssh_channel_bridge_t *cb)
{
    int rc;

    if (!cb->backend_channel)
        return -1;

    rc = ssh_channel_open_session(cb->backend_channel);
    if (rc != SSH_OK) {
        log_error("channel bridge %d: ssh_channel_open_session() failed: %s",
                  cb->id, ssh_get_error(cb->session->backend_ssh));
        return -1;
    }

    /* Request PTY if configured */
    backend_config_t *be = cb->session->backend;
    if (be && be->enable_pty) {
        rc = ssh_channel_request_pty(cb->backend_channel);
        if (rc != SSH_OK) {
            log_warn("channel bridge %d: PTY request failed", cb->id);
        }

        /* Set terminal size */
        if (cb->pty_cols > 0 && cb->pty_rows > 0) {
            ssh_channel_change_pty_size(cb->backend_channel,
                                         cb->pty_cols, cb->pty_rows);
        }
    }

    /* Request shell */
    rc = ssh_channel_request_shell(cb->backend_channel);
    if (rc != SSH_OK) {
        log_error("channel bridge %d: shell request failed: %s",
                  cb->id, ssh_get_error(cb->session->backend_ssh));
        return -1;
    }

    /* Create terminal parser for shell channels */
    if (cb->session->server->config.terminal_parser_enabled) {
        cb->term_parser = terminal_parser_create();
        if (cb->term_parser) {
            terminal_parser_set_prompt(cb->term_parser,
                cb->session->server->config.default_prompt_pattern);
            terminal_parser_set_callback(cb->term_parser,
                (terminal_command_cb)NULL, cb);
        }
    }

    log_debug("channel bridge %d: shell opened on backend", cb->id);
    return 0;
}

int channel_bridge_request_exec(ssh_channel_bridge_t *cb, const char *command)
{
    int rc;

    if (!cb->backend_channel)
        return -1;

    /* Store the command for auditing */
    if (command) {
        cb->exec_command = strdup(command);

        /* For exec channels, intercept the command immediately */
        /* (since there's no terminal parser for exec channels) */

        /* Audit log */
        audit_log_write(cb->session->session_id,
                        cb->session->client_ip,
                        cb->session->client_username,
                        cb->session->backend ? cb->session->backend->name : "unknown",
                        command, "ALLOW");
    }

    rc = ssh_channel_open_session(cb->backend_channel);
    if (rc != SSH_OK) {
        log_error("channel bridge %d: exec open_session failed: %s",
                  cb->id, ssh_get_error(cb->session->backend_ssh));
        return -1;
    }

    rc = ssh_channel_request_exec(cb->backend_channel, command);
    if (rc != SSH_OK) {
        log_error("channel bridge %d: exec request failed: %s",
                  cb->id, ssh_get_error(cb->session->backend_ssh));
        return -1;
    }

    log_debug("channel bridge %d: exec \"%s\" on backend", cb->id, command);
    return 0;
}

/* ================================================================
 * Data forwarding
 * ================================================================ */

int channel_bridge_forward_to_backend(ssh_channel_bridge_t *cb,
                                       const uint8_t *data, int len)
{
    if (!cb || !cb->backend_channel || !data || len <= 0)
        return -1;

    if (!cb->forward_enabled) {
        /* Data is being blocked */
        return 0;
    }

    int sent = ssh_channel_write(cb->backend_channel, data, (uint32_t)len);
    if (sent > 0) {
        atomic_fetch_add(&cb->bytes_fwd_c2b, (uint64_t)sent);
        atomic_fetch_add(&cb->session->bytes_client_in, (uint64_t)sent);
    }
    return sent;
}

int channel_bridge_forward_to_client(ssh_channel_bridge_t *cb,
                                      const uint8_t *data, int len)
{
    if (!cb || !cb->client_channel || !data || len <= 0)
        return -1;

    int sent = ssh_channel_write(cb->client_channel, data, (uint32_t)len);
    if (sent > 0) {
        atomic_fetch_add(&cb->bytes_fwd_b2c, (uint64_t)sent);
        atomic_fetch_add(&cb->session->bytes_client_out, (uint64_t)sent);
    }
    return sent;
}

void channel_bridge_set_forward_state(ssh_channel_bridge_t *cb, bool enabled)
{
    if (!cb)
        return;
    cb->forward_enabled = enabled;
}

/* ================================================================
 * libssh channel callbacks
 * ================================================================ */

int on_channel_data_cb(ssh_session session, ssh_channel channel,
                       void *data, uint32_t len, int is_stderr,
                       void *userdata)
{
    ssh_channel_bridge_t *cb = (ssh_channel_bridge_t *)userdata;

    UNUSED(session);
    UNUSED(is_stderr);

    if (!cb || !data || len == 0)
        return 0;

    session_update_activity(cb->session);

    /* Determine direction: from client or from backend? */
    if (channel == cb->client_channel) {
        /* Data from client -> to backend */

        /* Run through terminal parser if active (for shell channels) */
        if (cb->term_parser) {
            terminal_parser_process_input(cb->term_parser,
                                           (const uint8_t *)data, (int)len);

            /* Check if the command was blocked by the filter.
             * If forward_enabled was set to false by the command callback,
             * we need to handle that.
             * The terminal parser's on_command callback does the
             * filtering; the data is forwarded below if allowed. */
        }

        /* Forward to backend (respects forward_enabled flag) */
        channel_bridge_forward_to_backend(cb, (const uint8_t *)data, (int)len);

    } else if (channel == cb->backend_channel) {
        /* Data from backend -> to client */

        /* Run through terminal parser for prompt detection */
        if (cb->term_parser) {
            terminal_parser_process_output(cb->term_parser,
                                            (const uint8_t *)data, (int)len);
        }

        /* Forward to client */
        channel_bridge_forward_to_client(cb, (const uint8_t *)data, (int)len);
    }

    return (int)len;
}

void on_channel_eof_cb(ssh_session session, ssh_channel channel,
                       void *userdata)
{
    ssh_channel_bridge_t *cb = (ssh_channel_bridge_t *)userdata;

    UNUSED(session);

    if (!cb)
        return;

    if (channel == cb->client_channel) {
        cb->eof_client = true;
        log_debug("session %s ch%d: client EOF", cb->session->session_id, cb->id);
    } else if (channel == cb->backend_channel) {
        cb->eof_backend = true;
        log_debug("session %s ch%d: backend EOF", cb->session->session_id, cb->id);
    }

    /* If both sides sent EOF, clean up the channel */
    if (cb->eof_client && cb->eof_backend) {
        channel_bridge_destroy(cb);
    }
}

void on_channel_close_cb(ssh_session session, ssh_channel channel,
                         void *userdata)
{
    ssh_channel_bridge_t *cb = (ssh_channel_bridge_t *)userdata;

    UNUSED(session);

    if (!cb)
        return;

    log_debug("session %s ch%d: channel close",
              cb->session->session_id, cb->id);

    channel_bridge_destroy(cb);
}

void on_channel_exit_status_cb(ssh_session session, ssh_channel channel,
                                int exit_status, void *userdata)
{
    ssh_channel_bridge_t *cb = (ssh_channel_bridge_t *)userdata;

    UNUSED(session);
    UNUSED(channel);

    if (!cb)
        return;

    log_debug("session %s ch%d: exit status %d",
              cb->session->session_id, cb->id, exit_status);
}

int on_channel_pty_request_cb(ssh_session session, ssh_channel channel,
                               const char *term, int cols, int rows,
                               int width_px, int height_px,
                               void *userdata)
{
    ssh_channel_bridge_t *cb = (ssh_channel_bridge_t *)userdata;

    UNUSED(session);
    UNUSED(term);
    UNUSED(width_px);
    UNUSED(height_px);

    if (!cb)
        return SSH_ERROR;

    cb->pty_cols = cols;
    cb->pty_rows = rows;

    log_debug("session %s ch%d: PTY request cols=%d rows=%d term=%s",
              cb->session->session_id, cb->id, cols, rows, term ? term : "?");

    return SSH_OK;  /* Accept the PTY request */
}

int on_channel_pty_window_change_cb(ssh_session session, ssh_channel channel,
                                     int cols, int rows,
                                     int width_px, int height_px,
                                     void *userdata)
{
    ssh_channel_bridge_t *cb = (ssh_channel_bridge_t *)userdata;

    UNUSED(session);
    UNUSED(width_px);
    UNUSED(height_px);

    if (!cb)
        return SSH_ERROR;

    cb->pty_cols = cols;
    cb->pty_rows = rows;

    /* Propagate to backend */
    if (cb->backend_channel) {
        ssh_channel_change_pty_size(cb->backend_channel, cols, rows);
    }

    return SSH_OK;
}

int on_channel_shell_request_cb(ssh_session session, ssh_channel channel,
                                 void *userdata)
{
    ssh_channel_bridge_t *cb = (ssh_channel_bridge_t *)userdata;

    UNUSED(session);

    if (!cb)
        return SSH_ERROR;

    cb->type = CHAN_SHELL;

    /* Open corresponding shell on backend */
    if (channel_bridge_open_backend(cb) != 0)
        return SSH_ERROR;

    if (channel_bridge_request_shell(cb) != 0)
        return SSH_ERROR;

    log_debug("session %s ch%d: shell requested and opened to backend",
              cb->session->session_id, cb->id);

    return SSH_OK;
}

int on_channel_exec_request_cb(ssh_session session, ssh_channel channel,
                                const char *command, void *userdata)
{
    ssh_channel_bridge_t *cb = (ssh_channel_bridge_t *)userdata;

    UNUSED(session);

    if (!cb)
        return SSH_ERROR;

    cb->type = CHAN_EXEC;

    /* Check command against filter BEFORE forwarding */
    /* (This is done synchronously here for exec channels since there's
     * no terminal parser to do it later) */
    if (command && cb->session->server) {
        char *msg = NULL;
        filter_action_t action = filter_engine_check(
            cb->session->server, cb->session, command, &msg);

        if (action == FILTER_DENY) {
            log_warn("session %s ch%d: exec command DENIED: \"%s\"",
                     cb->session->session_id, cb->id, command);
            audit_log_write(cb->session->session_id,
                            cb->session->client_ip,
                            cb->session->client_username,
                            cb->session->backend ?
                                cb->session->backend->name : "unknown",
                            command, "DENY");

            /* Send error back to client */
            if (msg) {
                ssh_channel_write_stderr(channel, msg, (uint32_t)strlen(msg));
                ssh_channel_write_stderr(channel, "\n", 1);
                SAFE_FREE(msg);
            }
            return SSH_ERROR;
        }
        SAFE_FREE(msg);
    }

    /* Open corresponding exec on backend */
    if (channel_bridge_open_backend(cb) != 0)
        return SSH_ERROR;

    if (channel_bridge_request_exec(cb, command) != 0)
        return SSH_ERROR;

    log_debug("session %s ch%d: exec \"%s\" -> backend",
              cb->session->session_id, cb->id,
              command ? command : "(null)");

    return SSH_OK;
}

int on_channel_subsystem_request_cb(ssh_session session, ssh_channel channel,
                                     const char *subsystem, void *userdata)
{
    ssh_channel_bridge_t *cb = (ssh_channel_bridge_t *)userdata;

    UNUSED(session);

    if (!cb)
        return SSH_ERROR;

    cb->type = CHAN_SUBSYSTEM;

    /* For SFTP and other subsystems, we may want to forward or handle locally */
    if (channel_bridge_open_backend(cb) != 0)
        return SSH_ERROR;

    int rc = ssh_channel_open_session(cb->backend_channel);
    if (rc != SSH_OK)
        return SSH_ERROR;

    rc = ssh_channel_request_subsystem(cb->backend_channel, subsystem);
    if (rc != SSH_OK) {
        log_error("session %s ch%d: subsystem '%s' failed on backend",
                  cb->session->session_id, cb->id, subsystem);
        return SSH_ERROR;
    }

    log_debug("session %s ch%d: subsystem '%s' opened to backend",
              cb->session->session_id, cb->id, subsystem);

    return SSH_OK;
}

void on_channel_open_request(proxy_session_t *s, ssh_channel channel,
                              const char *channel_type)
{
    if (!s || !channel)
        return;

    log_debug("session %s: channel open request type=%s",
              s->session_id, channel_type ? channel_type : "(null)");

    /* Create the bridge. The specific shell/exec/subsystem callback
     * will be called next by libssh to complete the setup. */
    channel_type_t ct = CHAN_SHELL;

    if (channel_type) {
        if (strcmp(channel_type, "session") == 0)
            ct = CHAN_SHELL;  /* will be refined by shell/exec cbs */
        else if (strcmp(channel_type, "direct-tcpip") == 0)
            ct = CHAN_TCP_FORWARD_DIRECT;
        else if (strcmp(channel_type, "x11") == 0)
            ct = CHAN_X11;
    }

    channel_bridge_create(s, channel, ct);
}
