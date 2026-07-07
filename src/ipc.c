/**
 * ipc.c - Inter-Process Communication
 *
 * Linux: Unix Domain Sockets
 * Windows: TCP localhost sockets
 *
 * Wire format: [4-byte type][4-byte length][N-byte JSON payload]
 */
#include "ipc.h"
#include "logger.h"

#ifdef PLATFORM_LINUX
  #include <sys/un.h>
#endif
#include <fcntl.h>
#include <errno.h>
#include <string.h>
#include <stdio.h>

#ifdef PLATFORM_WINDOWS
  #include <winsock2.h>
  #include <ws2tcpip.h>
  #define DEFAULT_IPC_PORT  18899  /* TCP port for IPC on Windows */
#endif

static pthread_mutex_t g_ipc_write_lock = PTHREAD_MUTEX_INITIALIZER;
#ifdef PLATFORM_WINDOWS
static int g_winsock_initialized = 0;
#endif

/* ================================================================
 * Helper: initialize Winsock on Windows
 * ================================================================ */

#ifdef PLATFORM_WINDOWS
static void ipc_winsock_init(void)
{
    if (g_winsock_initialized) return;
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) == 0) {
        g_winsock_initialized = 1;
    }
}
#endif

/* ================================================================
 * Helper: read/write exactly N bytes
 * ================================================================ */

static ssize_t read_exact(int fd, void *buf, size_t n)
{
    size_t total = 0;
    while (total < n) {
        ssize_t rc = recv(fd, (char *)buf + total, (int)(n - total), 0);
        if (rc < 0) {
            int e = errno;
#ifdef PLATFORM_WINDOWS
            e = WSAGetLastError();
#endif
            if (e == EINTR) continue;
#ifdef PLATFORM_WINDOWS
            if (e == WSAEWOULDBLOCK) return -2;
#else
            if (e == EAGAIN || e == EWOULDBLOCK) return -2;
#endif
            return -1;
        }
        if (rc == 0) return (ssize_t)total;
        total += (size_t)rc;
    }
    return (ssize_t)total;
}

static ssize_t write_exact(int fd, const void *buf, size_t n)
{
    size_t total = 0;
    while (total < n) {
        ssize_t rc = send(fd, (const char *)buf + total, (int)(n - total), 0);
        if (rc < 0) {
            int e = errno;
#ifdef PLATFORM_WINDOWS
            e = WSAGetLastError();
#endif
            if (e == EINTR) continue;
#ifdef PLATFORM_WINDOWS
            if (e == WSAEWOULDBLOCK) return -2;
#else
            if (e == EAGAIN || e == EWOULDBLOCK) return -2;
#endif
            return -1;
        }
        total += (size_t)rc;
    }
    return (ssize_t)total;
}

/* ================================================================
 * Parse port from socket path (for TCP fallback)
 * ================================================================ */

#ifdef PLATFORM_WINDOWS
static int ipc_extract_port(const char *socket_path)
{
    /* Format: "localhost:18899" or just the port number */
    const char *colon = strrchr(socket_path, ':');
    if (colon) return atoi(colon + 1);
    return DEFAULT_IPC_PORT;
}
#endif

/* ================================================================
 * Server-side
 * ================================================================ */

int ipc_server_create(const char *socket_path)
{
    int fd;

    if (!socket_path) {
        log_error("%s", "IPC: no socket path provided");
        return -1;
    }

#ifdef PLATFORM_WINDOWS
    ipc_winsock_init();
    int port = ipc_extract_port(socket_path);

    fd = (int)socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        log_error("IPC: socket() failed: %d", WSAGetLastError());
        return -1;
    }

    int optval = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, (const char *)&optval, sizeof(optval));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)port);

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        log_error("IPC: bind(localhost:%d) failed: %d", port, WSAGetLastError());
        closesocket(fd);
        return -1;
    }
#else
    unlink(socket_path);  /* Remove old socket file */

    fd = (int)socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        log_error("IPC: socket() failed: %s", strerror(errno));
        return -1;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, socket_path, sizeof(addr.sun_path) - 1);

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        log_error("IPC: bind('%s') failed: %s", socket_path, strerror(errno));
        close(fd);
        return -1;
    }

    chmod(socket_path, 0660);
#endif

    if (listen(fd, 8) < 0) {
#ifdef PLATFORM_WINDOWS
        log_error("IPC: listen() failed: %d", WSAGetLastError());
        closesocket(fd);
#else
        log_error("IPC: listen() failed: %s", strerror(errno));
        close(fd);
        unlink(socket_path);
#endif
        return -1;
    }

    log_info("IPC server listening (fd=%d)", fd);
    return fd;
}

int ipc_server_set_nonblocking(int fd)
{
#ifdef PLATFORM_WINDOWS
    u_long mode = 1;
    return ioctlsocket(fd, FIONBIO, &mode);
#else
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return -1;
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
#endif
}

int ipc_server_accept(int server_fd)
{
#ifdef PLATFORM_WINDOWS
    struct sockaddr_in addr;
    int addr_len = sizeof(addr);
    int client_fd = (int)accept(server_fd, (struct sockaddr *)&addr, &addr_len);
#else
    struct sockaddr_un addr;
    socklen_t addr_len = sizeof(addr);
    int client_fd = accept(server_fd, (struct sockaddr *)&addr, &addr_len);
#endif
    if (client_fd < 0) {
#ifdef PLATFORM_WINDOWS
        int e = WSAGetLastError();
        if (e != WSAEWOULDBLOCK)
            log_error("IPC: accept() failed: %d", e);
#else
        if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
            log_error("IPC: accept() failed: %s", strerror(errno));
#endif
        return -1;
    }

    ipc_server_set_nonblocking(client_fd);
    return client_fd;
}

void ipc_server_close(int fd, const char *socket_path)
{
    if (fd >= 0) {
#ifdef PLATFORM_WINDOWS
        closesocket(fd);
#else
        close(fd);
        if (socket_path) unlink(socket_path);
#endif
    }
    log_info("%s", "IPC server closed");
}

/* ================================================================
 * Client-side
 * ================================================================ */

int ipc_client_connect(const char *socket_path)
{
    int fd;

    if (!socket_path) return -1;

#ifdef PLATFORM_WINDOWS
    ipc_winsock_init();
    int port = ipc_extract_port(socket_path);

    fd = (int)socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)port);

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        log_error("IPC client: connect(localhost:%d) failed: %d",
                  port, WSAGetLastError());
        closesocket(fd);
        return -1;
    }
#else
    fd = (int)socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, socket_path, sizeof(addr.sun_path) - 1);

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        log_error("IPC client: connect('%s') failed: %s",
                  socket_path, strerror(errno));
        close(fd);
        return -1;
    }
#endif

    log_info("IPC client connected (fd=%d)", fd);
    return fd;
}

void ipc_client_disconnect(int fd)
{
    if (fd >= 0) {
#ifdef PLATFORM_WINDOWS
        closesocket(fd);
#else
        close(fd);
#endif
    }
}

/* ================================================================
 * Message send/receive
 * ================================================================ */

int ipc_send_message(int fd, uint32_t type, const char *json_str, int json_len)
{
    uint32_t header[2];
    struct iovec {
        void  *iov_base;
        size_t iov_len;
    } iov[2];

    if (fd < 0 || !json_str) return -1;

    header[0] = htonl(type);
    header[1] = htonl((uint32_t)json_len);

    iov[0].iov_base = header;
    iov[0].iov_len  = sizeof(header);
    iov[1].iov_base = (void *)json_str;
    iov[1].iov_len  = (size_t)json_len;

    pthread_mutex_lock(&g_ipc_write_lock);
    ssize_t total = 0;
    for (int i = 0; i < 2; i++) {
        ssize_t n = write_exact(fd, iov[i].iov_base, iov[i].iov_len);
        if (n < 0) {
            pthread_mutex_unlock(&g_ipc_write_lock);
            return -1;
        }
        total += n;
    }
    pthread_mutex_unlock(&g_ipc_write_lock);

    return (total == (ssize_t)(8 + json_len)) ? 0 : -1;
}

ipc_message_t *ipc_recv_message(int fd)
{
    uint32_t header[2];
    ssize_t n;

    if (fd < 0) return NULL;

    n = read_exact(fd, header, sizeof(header));
    if (n != sizeof(header)) return NULL;

    uint32_t type = ntohl(header[0]);
    uint32_t len  = ntohl(header[1]);

    if (len > IPC_MAX_PAYLOAD) {
        log_error("IPC: message too large (%u bytes)", len);
        return NULL;
    }

    ipc_message_t *msg = malloc(sizeof(ipc_message_t) + (size_t)len + 1);
    if (!msg) return NULL;

    msg->type = type;
    msg->length = len;

    if (len > 0) {
        n = read_exact(fd, msg->data, len);
        if (n != (ssize_t)len) {
            free(msg);
            return NULL;
        }
    }
    msg->data[len] = '\0';
    return msg;
}

ipc_message_t *ipc_recv_message_nonblock(int fd)
{
#ifdef PLATFORM_WINDOWS
    u_long mode = 1;
    ioctlsocket(fd, FIONBIO, &mode);
#else
    int flags = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, flags | O_NONBLOCK);
#endif

    ipc_message_t *msg = ipc_recv_message(fd);

    /* Restore: no need, keep non-blocking */
    return msg;
}

void ipc_message_free(ipc_message_t *msg)
{
    if (msg) free(msg);
}

ipc_message_t *ipc_request_response(int fd, uint32_t req_type,
                                     const char *json_str, int json_len,
                                     int timeout_ms)
{
    struct timeval tv;
    fd_set readfds;
    int rc;

    UNUSED(timeout_ms);

    if (ipc_send_message(fd, req_type, json_str, json_len) != 0)
        return NULL;

    FD_ZERO(&readfds);
    FD_SET((unsigned int)fd, &readfds);

    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;

    rc = select(fd + 1, &readfds, NULL, NULL, &tv);
    if (rc <= 0) return NULL;

    return ipc_recv_message(fd);
}
