/**
 * ipc.h - Inter-Process Communication via Unix Domain Socket
 *
 * Provides framed JSON message passing between ssh_proxy_main (proxy)
 * and ssh_proxy_web (HTTP management server).
 *
 * Wire format:
 *   [4-byte type (network order)] [4-byte length (network order)] [N-byte JSON]
 */
#ifndef IPC_H
#define IPC_H

#include "common.h"

/* ================================================================
 * IPC message structure
 * ================================================================ */

typedef struct {
    uint32_t type;       /* ipc_msg_type_t */
    uint32_t length;     /* payload length in bytes */
    uint8_t  data[];     /* flexible array: JSON payload */
} ipc_message_t;

/* ================================================================
 * Server-side (proxy process)
 * ================================================================ */

/**
 * Create and bind the IPC server Unix domain socket.
 * Returns the listening fd, or -1 on error.
 */
int ipc_server_create(const char *socket_path);

/**
 * Set the server socket to non-blocking mode.
 */
int ipc_server_set_nonblocking(int fd);

/**
 * Accept a new client connection on the IPC server socket.
 * Returns the client fd, or -1 on error / no pending connections.
 */
int ipc_server_accept(int server_fd);

/**
 * Close the IPC server socket and remove the socket file.
 */
void ipc_server_close(int fd, const char *socket_path);

/* ================================================================
 * Client-side (web process)
 * ================================================================ */

/**
 * Connect to the IPC server as a client.
 * Returns the connected fd, or -1 on error.
 */
int ipc_client_connect(const char *socket_path);

/**
 * Disconnect from the IPC server.
 */
void ipc_client_disconnect(int fd);

/* ================================================================
 * Messaging (both sides)
 * ================================================================ */

/**
 * Send a framed JSON message over the IPC socket.
 * This function is thread-safe for writes (uses internal mutex).
 * Returns 0 on success, -1 on error.
 */
int ipc_send_message(int fd, uint32_t type, const char *json_str, int json_len);

/**
 * Receive a framed JSON message from the IPC socket.
 * Blocks until a complete message is available (or error/EOF).
 * Returns a newly allocated ipc_message_t, or NULL on error/EOF.
 * Caller must free with ipc_message_free().
 */
ipc_message_t *ipc_recv_message(int fd);

/**
 * Free an IPC message.
 */
void ipc_message_free(ipc_message_t *msg);

/**
 * Send a request and wait for a response (request-response pattern).
 * Returns the response message, or NULL on timeout/error.
 * Caller must free with ipc_message_free().
 */
ipc_message_t *ipc_request_response(int fd, uint32_t req_type,
                                     const char *json_str, int json_len,
                                     int timeout_ms);

/**
 * Non-blocking receive: returns NULL immediately if no data is available.
 */
ipc_message_t *ipc_recv_message_nonblock(int fd);

#endif /* IPC_H */
