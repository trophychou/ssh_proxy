/**
 * rpc_client.h - HTTP/JSON-RPC client for external services
 *
 * Used to call external authentication and configuration services.
 * Supports HTTP and HTTPS with configurable timeouts and retries.
 */
#ifndef RPC_CLIENT_H
#define RPC_CLIENT_H

#include "common.h"

/* ================================================================
 * RPC client handle (opaque)
 * ================================================================ */

typedef struct rpc_client rpc_client_t;

/* ================================================================
 * Public API
 * ================================================================ */

/**
 * Create an RPC client handle.
 *
 * @param base_url    Base URL of the RPC service (e.g., "https://auth.internal/api")
 * @param api_key     API key / bearer token (may be NULL)
 * @param timeout_ms  Request timeout in milliseconds
 * @return New client handle, or NULL on failure.
 */
rpc_client_t *rpc_client_create(const char *base_url,
                                 const char *api_key,
                                 int timeout_ms);

/**
 * Destroy the RPC client handle.
 */
void rpc_client_destroy(rpc_client_t *client);

/**
 * Make an RPC call (JSON-RPC style).
 *
 * @param client  RPC client handle
 * @param method  RPC method name (e.g., "auth.verify_credentials")
 * @param params  JSON string of parameters
 * @return JSON string of response (caller must free), or NULL on error.
 */
char *rpc_client_call(rpc_client_t *client,
                      const char *method,
                      const char *params_json);

/**
 * Make an HTTP GET request.
 *
 * @param client  RPC client handle
 * @param path    URL path (appended to base_url)
 * @return Response body (caller must free), or NULL on error.
 */
char *rpc_client_get(rpc_client_t *client, const char *path);

/**
 * Make an HTTP POST request with JSON body.
 *
 * @param client  RPC client handle
 * @param path    URL path (appended to base_url)
 * @param body    JSON body
 * @return Response body (caller must free), or NULL on error.
 */
char *rpc_client_post(rpc_client_t *client,
                      const char *path,
                      const char *body_json);

/**
 * Set the number of retries on transient failures.
 */
void rpc_client_set_retries(rpc_client_t *client, int retries);

/**
 * Perform a health check: returns true if the RPC service is reachable.
 */
bool rpc_client_health_check(rpc_client_t *client);

/**
 * Get the base URL of the RPC client.
 */
const char *rpc_client_get_base_url(rpc_client_t *client);

#endif /* RPC_CLIENT_H */
