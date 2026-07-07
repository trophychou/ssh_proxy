/**
 * rpc_client.c - HTTP/JSON-RPC client for external services
 *
 * Wraps libcurl to provide simple HTTP GET/POST calls to external
 * authentication and configuration services. Supports HTTPS,
 * configurable timeouts, and automatic retries.
 */
#include "rpc_client.h"
#include "logger.h"

#ifdef USE_LIBCURL
#include <curl/curl.h>
#endif

#include <stdlib.h>
#include <string.h>

/* ================================================================
 * RPC client structure
 * ================================================================ */

struct rpc_client {
    char   *base_url;
    char   *api_key;
    int     timeout_ms;
    int     retries;
};

/* ================================================================
 * Response buffer for curl write callback
 * ================================================================ */

typedef struct {
    char   *data;
    size_t  len;
    size_t  cap;
} response_buf_t;

#ifdef USE_LIBCURL
static size_t curl_write_cb(char *ptr, size_t size, size_t nmemb, void *userdata)
{
    response_buf_t *buf = (response_buf_t *)userdata;
    size_t total = size * nmemb;
    size_t needed = buf->len + total + 1;

    if (needed > buf->cap) {
        size_t new_cap = buf->cap * 2;
        if (new_cap < needed) new_cap = needed;
        char *new_data = realloc(buf->data, new_cap);
        if (!new_data) return 0;
        buf->data = new_data;
        buf->cap = new_cap;
    }

    memcpy(buf->data + buf->len, ptr, total);
    buf->len += total;
    buf->data[buf->len] = '\0';

    return total;
}
#endif

/* ================================================================
 * Create / Destroy
 * ================================================================ */

rpc_client_t *rpc_client_create(const char *base_url,
                                 const char *api_key,
                                 int timeout_ms)
{
    rpc_client_t *client;

    client = calloc(1, sizeof(*client));
    if (!client)
        return NULL;

    client->base_url = base_url ? strdup(base_url) : NULL;
    client->api_key = api_key ? strdup(api_key) : NULL;
    client->timeout_ms = timeout_ms > 0 ? timeout_ms : DEFAULT_RPC_TIMEOUT_MS;
    client->retries = 2;

    log_debug("RPC client created: base_url=%s timeout=%dms",
              client->base_url ? client->base_url : "(null)",
              client->timeout_ms);

    return client;
}

void rpc_client_destroy(rpc_client_t *client)
{
    if (!client)
        return;

    SAFE_FREE(client->base_url);
    SAFE_FREE(client->api_key);
    SAFE_FREE(client);
}

/* ================================================================
 * HTTP requests
 * ================================================================ */

#ifdef USE_LIBCURL

static CURL *setup_curl_handle(rpc_client_t *client, const char *url)
{
    CURL *curl = curl_easy_init();
    if (!curl) return NULL;

    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, (long)client->timeout_ms);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, (long)(client->timeout_ms / 2));
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, curl_write_cb);
    curl_easy_setopt(curl, CURLOPT_USERAGENT,
                     "SSH-Proxy/" SSH_PROXY_VERSION);

    /* SSL options (for development: don't verify in non-production) */
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 0L);

    /* API key header */
    if (client->api_key) {
        struct curl_slist *headers = NULL;
        char auth_header[512];
        snprintf(auth_header, sizeof(auth_header),
                 "Authorization: Bearer %s", client->api_key);
        headers = curl_slist_append(headers, "Content-Type: application/json");
        headers = curl_slist_append(headers, auth_header);
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    }

    return curl;
}

char *rpc_client_call(rpc_client_t *client, const char *method,
                      const char *params_json)
{
    char url[2048];
    char body[4096];

    if (!client || !method)
        return NULL;

    /* Build JSON-RPC style request */
    snprintf(body, sizeof(body),
             "{\"jsonrpc\":\"2.0\",\"method\":\"%s\",\"params\":%s,\"id\":1}",
             method, params_json ? params_json : "{}");

    snprintf(url, sizeof(url), "%s/rpc", client->base_url);

    return rpc_client_post(client, "/rpc", body);
}

char *rpc_client_get(rpc_client_t *client, const char *path)
{
    char url[2048];

    if (!client || !path)
        return NULL;

    snprintf(url, sizeof(url), "%s%s", client->base_url, path);

    for (int attempt = 0; attempt <= client->retries; attempt++) {
        CURL *curl = setup_curl_handle(client, url);
        if (!curl) return NULL;

        response_buf_t buf = { .data = malloc(4096), .len = 0, .cap = 4096 };
        if (!buf.data) {
            curl_easy_cleanup(curl);
            return NULL;
        }
        buf.data[0] = '\0';

        curl_easy_setopt(curl, CURLOPT_WRITEDATA, &buf);

        CURLcode rc = curl_easy_perform(curl);
        long http_code = 0;
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);
        curl_easy_cleanup(curl);

        if (rc == CURLE_OK && http_code >= 200 && http_code < 300) {
            return buf.data;  /* caller frees */
        }

        log_warn("RPC GET %s failed (attempt %d/%d, HTTP %ld, rc=%d)",
                 url, attempt + 1, client->retries + 1, http_code, rc);
        free(buf.data);

        if (rc == CURLE_OK && http_code < 500) {
            /* Client error: don't retry */
            break;
        }
    }

    return NULL;
}

char *rpc_client_post(rpc_client_t *client, const char *path,
                      const char *body_json)
{
    char url[2048];

    if (!client || !path || !body_json)
        return NULL;

    snprintf(url, sizeof(url), "%s%s", client->base_url, path);

    for (int attempt = 0; attempt <= client->retries; attempt++) {
        CURL *curl = setup_curl_handle(client, url);
        if (!curl) return NULL;

        response_buf_t buf = { .data = malloc(4096), .len = 0, .cap = 4096 };
        if (!buf.data) {
            curl_easy_cleanup(curl);
            return NULL;
        }
        buf.data[0] = '\0';

        curl_easy_setopt(curl, CURLOPT_WRITEDATA, &buf);
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body_json);
        curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, (long)strlen(body_json));

        CURLcode rc = curl_easy_perform(curl);
        long http_code = 0;
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);
        curl_easy_cleanup(curl);

        if (rc == CURLE_OK && http_code >= 200 && http_code < 300) {
            return buf.data;
        }

        log_warn("RPC POST %s failed (attempt %d/%d, HTTP %ld, rc=%d)",
                 url, attempt + 1, client->retries + 1, http_code, rc);
        free(buf.data);

        if (rc == CURLE_OK && http_code < 500)
            break;
    }

    return NULL;
}

#else /* !USE_LIBCURL -- stub implementations */

char *rpc_client_call(rpc_client_t *client, const char *method,
                      const char *params_json)
{
    UNUSED(client);
    UNUSED(method);
    UNUSED(params_json);
    log_warn("RPC client compiled without libcurl support");
    return NULL;
}

char *rpc_client_get(rpc_client_t *client, const char *path)
{
    UNUSED(client);
    UNUSED(path);
    log_warn("RPC client compiled without libcurl support");
    return NULL;
}

char *rpc_client_post(rpc_client_t *client, const char *path,
                      const char *body_json)
{
    UNUSED(client);
    UNUSED(path);
    UNUSED(body_json);
    log_warn("RPC client compiled without libcurl support");
    return NULL;
}

#endif /* USE_LIBCURL */

/* ================================================================
 * Utility methods
 * ================================================================ */

void rpc_client_set_retries(rpc_client_t *client, int retries)
{
    if (client)
        client->retries = retries;
}

bool rpc_client_health_check(rpc_client_t *client)
{
    if (!client)
        return false;

    char *resp = rpc_client_get(client, "/health");
    if (resp) {
        free(resp);
        return true;
    }
    return false;
}

const char *rpc_client_get_base_url(rpc_client_t *client)
{
    return client ? client->base_url : NULL;
}
