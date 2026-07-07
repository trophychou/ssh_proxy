/**
 * ssh_channel.h - SSH channel bridging (client <-> backend)
 *
 * Each proxy session may have multiple channels (shell, exec,
 * subsystem, direct-tcpip, X11). Each channel is bridged between
 * the client-side SSH channel and the backend-side SSH channel.
 */
#ifndef SSH_CHANNEL_H
#define SSH_CHANNEL_H

#include "common.h"
#include <pthread.h>

/* Forward declarations */
struct proxy_session;
struct terminal_parser;

typedef struct ssh_session_struct *ssh_session;
typedef struct ssh_channel_struct *ssh_channel;

/* ================================================================
 * Channel bridge structure
 * ================================================================ */

typedef struct ssh_channel_bridge {
    int                     id;               /* local sequential ID */
    struct proxy_session   *session;

    /* SSH channels */
    ssh_channel             client_channel;   /* client-side libssh channel */
    ssh_channel             backend_channel;  /* backend-side libssh channel */

    channel_type_t          type;

    /* For exec channels: the command text captured at open time */
    char                   *exec_command;

    /* For shell channels: per-channel terminal parser */
    struct terminal_parser *term_parser;

    /* Forwarding state */
    bool                    forward_enabled;  /* set false during DENY */
    bool                    eof_client;       /* client sent EOF */
    bool                    eof_backend;      /* backend sent EOF */
    bool                    alternate_screen; /* detected alternate screen mode */

    /* PTY dimensions */
    int                     pty_cols;
    int                     pty_rows;

    /* Statistics */
    time_t                  opened_at;
    atomic_uint_fast64_t    bytes_fwd_c2b;
    atomic_uint_fast64_t    bytes_fwd_b2c;

    /* For direct-tcpip: the raw TCP socket fd */
    int                     forward_fd;

    /* Linked list */
    struct ssh_channel_bridge *next;
} ssh_channel_bridge_t;

/* ================================================================
 * Channel lifecycle API
 * ================================================================ */

/**
 * Create a new channel bridge for the given client channel.
 */
ssh_channel_bridge_t *channel_bridge_create(struct proxy_session *s,
                                             ssh_channel client_chan,
                                             channel_type_t type);

/**
 * Destroy a channel bridge and free resources.
 */
void channel_bridge_destroy(ssh_channel_bridge_t *cb);

/**
 * Open the corresponding channel on the backend side.
 * Returns 0 on success, -1 on failure.
 */
int channel_bridge_open_backend(ssh_channel_bridge_t *cb);

/**
 * Request a shell on the backend channel.
 */
int channel_bridge_request_shell(ssh_channel_bridge_t *cb);

/**
 * Request exec of a command on the backend channel.
 */
int channel_bridge_request_exec(ssh_channel_bridge_t *cb, const char *command);

/**
 * Forward data from client to backend (after filtering).
 */
int channel_bridge_forward_to_backend(ssh_channel_bridge_t *cb,
                                       const uint8_t *data, int len);

/**
 * Forward data from backend to client.
 */
int channel_bridge_forward_to_client(ssh_channel_bridge_t *cb,
                                      const uint8_t *data, int len);

/**
 * Enable or disable forwarding (used by filter engine for DENY action).
 */
void channel_bridge_set_forward_state(ssh_channel_bridge_t *cb, bool enabled);

/* ================================================================
 * libssh callback functions (called by libssh from event loop thread)
 * ================================================================ */

/**
 * Called when the client requests a new channel open.
 */
void on_channel_open_request(struct proxy_session *s, ssh_channel channel,
                              const char *channel_type);

/**
 * Called when data arrives on a channel.
 */
int on_channel_data_cb(ssh_session session, ssh_channel channel,
                       void *data, uint32_t len, int is_stderr,
                       void *userdata);

/**
 * Called when a channel receives EOF.
 */
void on_channel_eof_cb(ssh_session session, ssh_channel channel,
                       void *userdata);

/**
 * Called when a channel is closed.
 */
void on_channel_close_cb(ssh_session session, ssh_channel channel,
                         void *userdata);

/**
 * Called when a channel process exits (for exec/shell).
 */
void on_channel_exit_status_cb(ssh_session session, ssh_channel channel,
                                int exit_status, void *userdata);

/**
 * Called when PTY is requested by the client.
 */
int on_channel_pty_request_cb(ssh_session session, ssh_channel channel,
                               const char *term, int cols, int rows,
                               int width_px, int height_px, void *userdata);

/**
 * Called when terminal window size changes.
 */
int on_channel_pty_window_change_cb(ssh_session session, ssh_channel channel,
                                     int cols, int rows,
                                     int width_px, int height_px,
                                     void *userdata);

/**
 * Called when client requests a shell.
 */
int on_channel_shell_request_cb(ssh_session session, ssh_channel channel,
                                 void *userdata);

/**
 * Called when client requests exec of a command.
 */
int on_channel_exec_request_cb(ssh_session session, ssh_channel channel,
                                const char *command, void *userdata);

/**
 * Called when client requests a subsystem.
 */
int on_channel_subsystem_request_cb(ssh_session session, ssh_channel channel,
                                     const char *subsystem, void *userdata);

#endif /* SSH_CHANNEL_H */
