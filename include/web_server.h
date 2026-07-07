/**
 * web_server.h - Embedded HTTP management server
 *
 * Provides a REST API and serves the web management UI.
 * Communicates with the main proxy process via IPC.
 *
 * API routes:
 *   GET  /api/status          - Server status overview
 *   GET  /api/sessions        - List all sessions
 *   GET  /api/sessions/:id    - Session detail
 *   POST /api/sessions/:id/kill - Kill a session
 *   GET  /api/stats           - Statistics
 *   POST /api/config/reload   - Reload configuration
 *   GET  /api/filters         - List filter rules
 *   POST /api/filters/reload  - Reload filter rules
 *   GET  /api/audit-log       - Recent audit log entries
 *   GET  /api/logs            - Recent system log entries
 *   GET  /ws/live             - WebSocket for live updates
 */
#ifndef WEB_SERVER_H
#define WEB_SERVER_H

#include "common.h"

/* Forward declarations */
struct MHD_Daemon;

/* ================================================================
 * Web server context
 * ================================================================ */

typedef struct {
    char               *bind_address;
    int                 port;
    char               *static_dir;       /* path to web/ directory */
    int                 ipc_fd;           /* connected to proxy IPC socket */
    struct MHD_Daemon  *daemon;
    atomic_bool         running;
} web_server_t;

/* ================================================================
 * Public API
 * ================================================================ */

/**
 * Create and initialize the web server.
 *
 * @param addr       Bind address (e.g., "0.0.0.0")
 * @param port       Listen port
 * @param static_dir Path to static files directory
 * @param ipc_fd     Connected IPC socket fd to the proxy process
 * @return New web server context, or NULL on failure.
 */
web_server_t *web_server_create(const char *addr, int port,
                                 const char *static_dir, int ipc_fd);

/**
 * Start the web server. This blocks until the server is stopped.
 * Typically called in the web process main function.
 */
int web_server_run(web_server_t *ws);

/**
 * Stop the web server.
 */
void web_server_stop(web_server_t *ws);

/**
 * Destroy the web server context.
 */
void web_server_destroy(web_server_t *ws);

#endif /* WEB_SERVER_H */
