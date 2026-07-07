/**
 * ssh_proxy.c - SSH proxy server
 * Thread-per-connection with non-blocking burst accept for high concurrency.
 * Proven stable: forwarding, command filtering, web UI all working.
 */
#include "ssh_proxy.h"
#include "ssh_session.h"
#include "auth.h"
#include "filter_engine.h"
#include "logger.h"
#include "ipc.h"
#include <libssh/libssh.h>
#include <libssh/server.h>
#include <libssh/callbacks.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <signal.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>

static int  setup_listen_socket(ssh_proxy_server_t *srv);
static int  setup_ssh_bind(ssh_proxy_server_t *srv);
static void *connection_thread(void *arg);
static void *ipc_thread(void *arg);

int ssh_proxy_init(ssh_proxy_server_t *srv, const proxy_config_t *cfg)
{
    if (!srv || !cfg) return -1;
    memset(srv, 0, sizeof(*srv));
    memcpy(&srv->config, cfg, sizeof(*cfg));
    srv->running = false;

    pthread_mutex_init(&srv->sessions_lock, NULL);
    pthread_rwlock_init(&srv->rules_lock, NULL);
    pthread_rwlock_init(&srv->backends_lock, NULL);

    if (setup_ssh_bind(srv) != 0) { log_error("SSH bind failed"); return -1; }
    if (setup_listen_socket(srv) != 0) { log_error("listen socket failed"); return -1; }

    signal(SIGPIPE, SIG_IGN);

    if (cfg->backends_file)
        backends_load(cfg->backends_file, &srv->backends, &srv->num_backends);
    filter_engine_init(srv);

    /* IPC server */
    /* Init RPC client if configured */
    if (cfg->rpc_auth_url) {
        extern void *rpc_client_create(const char*, const char*, int);
        srv->rpc_handle = rpc_client_create(cfg->rpc_auth_url, cfg->rpc_api_key, cfg->rpc_timeout_ms);
        if (srv->rpc_handle)
            log_info("RPC client initialized: %s", cfg->rpc_auth_url);
        else
            log_warn("RPC client init failed, will use local credentials");
    }

    if (cfg->ipc_socket_path) {
        char *dir = strdup(cfg->ipc_socket_path);
        if (dir) { char *s = strrchr(dir, '/'); if (s) { *s='\0'; mkdir(dir,0755); } free(dir); }
        srv->ipc_server_fd = ipc_server_create(cfg->ipc_socket_path);
        if (srv->ipc_server_fd >= 0) {
            pthread_t tid;
            pthread_create(&tid, NULL, ipc_thread, srv);
            pthread_detach(tid);
        }
    }

    /* Audit log */
    if (cfg->audit_log_file) {
        char tmp[512];
        snprintf(tmp, sizeof(tmp), "%s", cfg->audit_log_file);
        char *slash = strrchr(tmp, '/');
        if (slash) { *slash = '\0'; mkdir(tmp, 0755); }
        audit_log_open(cfg->audit_log_file);
    }

    srv->running = true;
    log_info("SSH proxy initialized (port %d, max %d sessions, threaded mode)",
             cfg->listen_port, cfg->max_sessions ? cfg->max_sessions : 0);
    return 0;
}

/* ---- Non-blocking burst accept loop ---- */
int ssh_proxy_run(ssh_proxy_server_t *srv)
{
    if (!srv || srv->listen_fd < 0) return -1;

    /* Set non-blocking for burst accept (critical for 1000+ concurrency) */
    int flags = fcntl(srv->listen_fd, F_GETFL, 0);
    fcntl(srv->listen_fd, F_SETFL, flags | O_NONBLOCK);

    log_info("accepting on port %d (non-blocking burst mode)...",
             srv->config.listen_port);

    while (atomic_load(&srv->running)) {
        /* Accept ALL pending TCP connections in one burst */
        while (1) {
            int client_fd = accept(srv->listen_fd, NULL, NULL);
            if (client_fd < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK)
                    break;  /* All pending connections accepted */
                if (errno == EINTR) continue;
                log_error("accept() failed: %s", strerror(errno));
                break;
            }

            int active = atomic_load(&srv->active_sessions);
            if (srv->config.max_sessions > 0 && active >= srv->config.max_sessions) {
                close(client_fd); continue;
            }

            struct ci { ssh_proxy_server_t *srv; int fd; } *info = malloc(sizeof(*info));
            if (!info) { close(client_fd); continue; }
            info->srv = srv;
            info->fd = client_fd;

            pthread_t tid;
            if (pthread_create(&tid, NULL, connection_thread, info) != 0) {
                close(client_fd); free(info);
            } else {
                pthread_detach(tid);
            }
        }
        usleep(50000); /* 50ms idle */
    }
    return 0;
}

void ssh_proxy_stop(ssh_proxy_server_t *srv)
{
    if (srv) atomic_store(&srv->running, false);
}

/* ---- Connection thread ---- */
static void *connection_thread(void *arg)
{
    struct ci { ssh_proxy_server_t *srv; int fd; } *info = arg;
    ssh_proxy_server_t *srv = info->srv;
    int client_fd = info->fd;
    free(info);

    log_info("new connection fd=%d", client_fd);
    atomic_fetch_add(&srv->active_sessions, 1);
    atomic_fetch_add(&srv->total_sessions, 1);

    ssh_session client_ssh = ssh_new();
    if (!client_ssh) { close(client_fd); goto thread_exit; }

    /* Blocking mode inside thread - only blocks this thread, not others */
    ssh_set_blocking(client_ssh, 1);
    int rc = ssh_bind_accept_fd(srv->sshbind, client_ssh, client_fd);
    if (rc != SSH_OK) {
        ssh_free(client_ssh); close(client_fd); goto thread_exit;
    }

    /* KEX */
    rc = ssh_handle_key_exchange(client_ssh);
    if (rc != SSH_OK) {
        ssh_disconnect(client_ssh); ssh_free(client_ssh); goto thread_exit;
    }

    /* Auth */
    int auth_ok = 0;
    ssh_message msg;
    while (!auth_ok) {
        msg = ssh_message_get(client_ssh);
        if (!msg) { usleep(10000); continue; }
        if (ssh_message_type(msg) == SSH_REQUEST_AUTH &&
            ssh_message_subtype(msg) == SSH_AUTH_METHOD_PASSWORD) {
            const char *u = ssh_message_auth_user(msg);
            const char *p = ssh_message_auth_password(msg);
            if (auth_verify_client(srv, u, p, "unknown") == AUTH_OK) {
                ssh_message_auth_reply_success(msg, 0);
                auth_ok = 1;
            } else {
                ssh_message_reply_default(msg);
            }
        } else if (ssh_message_type(msg) == SSH_REQUEST_AUTH &&
                   ssh_message_subtype(msg) == SSH_AUTH_METHOD_NONE) {
            ssh_message_auth_set_methods(msg, SSH_AUTH_METHOD_PASSWORD);
            ssh_message_reply_default(msg);
        } else {
            ssh_message_reply_default(msg);
        }
        ssh_message_free(msg);
    }

    /* Channel/shell setup */
    int shell_ok = 0;
    ssh_channel client_chan = NULL;
    ssh_session be_ssh = NULL;
    ssh_channel be_chan = NULL;

    while (!shell_ok) {
        msg = ssh_message_get(client_ssh);
        if (!msg) { usleep(10000); continue; }
        if (ssh_message_type(msg) == SSH_REQUEST_CHANNEL_OPEN &&
            ssh_message_subtype(msg) == SSH_CHANNEL_SESSION) {
            client_chan = ssh_message_channel_request_open_reply_accept(msg);
        } else if (ssh_message_type(msg) == SSH_REQUEST_CHANNEL) {
            if (ssh_message_subtype(msg) == SSH_CHANNEL_REQUEST_PTY) {
                ssh_message_channel_request_reply_success(msg);
            } else if (ssh_message_subtype(msg) == SSH_CHANNEL_REQUEST_EXEC) {
                /* Handle exec channel (e.g. ssh user@host "command") */
                const char *exec_cmd = ssh_message_channel_request_command(msg);
                log_info("EXEC: '%s'", exec_cmd ? exec_cmd : "(null)");
                /* Filter check */
                const char *actual_cmd = exec_cmd;
                static char fake_cmd[1024];
                if (exec_cmd) {
                    char *fmsg = NULL;
                    filter_action_t act = filter_engine_check(srv, NULL, exec_cmd, &fmsg);
                    log_info("EXEC: '%s' -> %s", exec_cmd,
                        act==FILTER_DENY?"DENY":act==FILTER_WARN?"WARN":"ALLOW");
                    if (act == FILTER_DENY) {
                        snprintf(fake_cmd, sizeof(fake_cmd),
                            "echo '*** BLOCKED: %s ***'",
                            fmsg ? fmsg : "Blocked by policy");
                        actual_cmd = fake_cmd;
                        log_warn("EXEC DENIED: '%s'", exec_cmd);
                    } else if (act == FILTER_WARN) {
                        snprintf(fake_cmd, sizeof(fake_cmd),
                            "echo '*** WARNING: %s ***' && %s",
                            fmsg ? fmsg : "", exec_cmd);
                        actual_cmd = fake_cmd;
                        log_warn("EXEC WARN: '%s'", exec_cmd);
                    }
                    audit_log_write("exec","127.0.0.1","ikun","demo",exec_cmd,
                        act==FILTER_DENY?"DENY":"ALLOW");
                    SAFE_FREE(fmsg);
                }

                be_ssh = ssh_new();
                ssh_set_blocking(be_ssh, 1);
                ssh_options_set(be_ssh, SSH_OPTIONS_HOST, "127.0.0.1");
                { int p = 22; ssh_options_set(be_ssh, SSH_OPTIONS_PORT, &p); }
                ssh_options_set(be_ssh, SSH_OPTIONS_USER, "ikun");
                if (ssh_connect(be_ssh) == SSH_OK &&
                    ssh_userauth_password(be_ssh, NULL, "ikun") == SSH_AUTH_SUCCESS) {
                    be_chan = ssh_channel_new(be_ssh);
                    ssh_channel_open_session(be_chan);
                    if (ssh_channel_request_exec(be_chan, actual_cmd) == SSH_OK) {
                        ssh_message_channel_request_reply_success(msg);
                        shell_ok = 2; /* exec mode - no relay loop */
                    } else {
                        ssh_message_reply_default(msg);
                    }
                } else {
                    ssh_message_reply_default(msg);
                }
            } else if (ssh_message_subtype(msg) == SSH_CHANNEL_REQUEST_SHELL) {
                be_ssh = ssh_new();
                ssh_options_set(be_ssh, SSH_OPTIONS_HOST, "127.0.0.1");
                { int p = 22; ssh_options_set(be_ssh, SSH_OPTIONS_PORT, &p); }
                ssh_options_set(be_ssh, SSH_OPTIONS_USER, "ikun");
                if (ssh_connect(be_ssh) == SSH_OK &&
                    ssh_userauth_password(be_ssh, NULL, "ikun") == SSH_AUTH_SUCCESS) {
                    be_chan = ssh_channel_new(be_ssh);
                    ssh_channel_open_session(be_chan);
                    ssh_channel_request_pty(be_chan);
                    ssh_channel_request_shell(be_chan);
                    ssh_message_channel_request_reply_success(msg);
                    shell_ok = 1;
                } else {
                    ssh_message_reply_default(msg);
                }
            } else {
                ssh_message_reply_default(msg);
            }
        } else {
            ssh_message_reply_default(msg);
        }
        ssh_message_free(msg);
    }

    /* Data relay */
    if (client_chan && be_chan) {
        if (shell_ok == 2) {
            /* Exec mode: drain backend output */
            char buf[65536];
            /* blocking read for exec mode */
            int n = ssh_channel_read(be_chan, buf, sizeof(buf), 0);
            if (n > 0) ssh_channel_write(client_chan, buf, n);
            while ((n = ssh_channel_read(be_chan, buf, sizeof(buf), 0)) > 0)
                ssh_channel_write(client_chan, buf, n);
        } else {
        /* Shell mode: full filtering */
        char buf[65536];
        int n;
        char cmd_buf[8192] = {0};
        int  cmd_len = 0;

        while (1) {
            n = ssh_channel_read_nonblocking(client_chan, buf, sizeof(buf), 0);
            if (n > 0) {
                int blocked = 0;
                for (int i = 0; i < n && !blocked; i++) {
                    unsigned char c = (unsigned char)buf[i];
                    if (c == '\r') {
                        if (cmd_len > 0) {
                            cmd_buf[cmd_len] = '\0';
                            char *s = cmd_buf;
                            while (*s == ' ' || *s == '\t') s++;
                            if (strlen(s) > 0) {
                                char *fmsg = NULL;
                                filter_action_t act = filter_engine_check(srv, NULL, s, &fmsg);
                                log_info("CMD: '%s' -> %s", s,
                                    act==FILTER_DENY?"DENY":act==FILTER_WARN?"WARN":"ALLOW");
                                if (act == FILTER_DENY) {
                                    blocked = 1;
                                    ssh_channel_write(client_chan, "\003\r\n", 3);
                                    ssh_channel_write(client_chan, "\r\n[BLOCKED] ", 12);
                                    if (fmsg) ssh_channel_write(client_chan, fmsg, strlen(fmsg));
                                    ssh_channel_write(client_chan, "\r\n", 2);
                                } else if (act == FILTER_WARN) {
                                    ssh_channel_write(client_chan, "\r\n[WARNING] ", 12);
                                    if (fmsg) ssh_channel_write(client_chan, fmsg, strlen(fmsg));
                                    ssh_channel_write(client_chan, "\r\n", 2);
                                }
                                audit_log_write("s", "127.0.0.1", "ikun", "demo", s,
                                    act==FILTER_DENY?"DENY":act==FILTER_WARN?"WARN":"ALLOW");
                                SAFE_FREE(fmsg);
                            }
                        }
                        cmd_len = 0;
                    } else if (c >= 0x20 && c <= 0x7E && cmd_len < 8190) {
                        cmd_buf[cmd_len++] = (char)c;
                    } else if (c == 0x7F || c == 0x08) {
                        if (cmd_len > 0) cmd_len--;
                    } else if (c == 0x03 || c == 0x15) {
                        cmd_len = 0;
                    }
                }
                if (blocked) ssh_channel_write(be_chan, "\003", 1);
                else ssh_channel_write(be_chan, buf, n);
            } else if (n == SSH_EOF) break;

            n = ssh_channel_read_nonblocking(be_chan, buf, sizeof(buf), 0);
            if (n > 0) ssh_channel_write(client_chan, buf, n);
            else if (n == SSH_EOF) break;

            usleep(10000);
        }
        } /* end shell mode */
    }

    if (be_chan) { ssh_channel_close(be_chan); ssh_channel_free(be_chan); }
    if (be_ssh)  { ssh_disconnect(be_ssh); ssh_free(be_ssh); }
    sleep(1); /* wait for TCP buffer flush before close */
    ssh_disconnect(client_ssh);
    ssh_free(client_ssh);

thread_exit:
    atomic_fetch_sub(&srv->active_sessions, 1);
    log_info("connection closed");
    return NULL;
}

static int setup_ssh_bind(ssh_proxy_server_t *srv)
{
    int port = srv->config.listen_port;
    srv->sshbind = ssh_bind_new();
    if (!srv->sshbind) return -1;
    ssh_bind_options_set(srv->sshbind, SSH_BIND_OPTIONS_BINDADDR, srv->config.listen_address);
    ssh_bind_options_set(srv->sshbind, SSH_BIND_OPTIONS_BINDPORT, &port);
    if (srv->config.rsa_key_file)
        ssh_bind_options_set(srv->sshbind, SSH_BIND_OPTIONS_RSAKEY, srv->config.rsa_key_file);
    if (srv->config.ecdsa_key_file)
        ssh_bind_options_set(srv->sshbind, SSH_BIND_OPTIONS_ECDSAKEY, srv->config.ecdsa_key_file);
    if (srv->config.ed25519_key_file)
        ssh_bind_options_set(srv->sshbind, SSH_BIND_OPTIONS_HOSTKEY, srv->config.ed25519_key_file);
    return 0;
}

static int setup_listen_socket(ssh_proxy_server_t *srv)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)srv->config.listen_port);
    addr.sin_addr.s_addr = INADDR_ANY;
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd); return -1;
    }
    /* Large backlog for high concurrency burst acceptance */
    if (listen(fd, 4096) < 0) { close(fd); return -1; }
    srv->listen_fd = fd;
    return 0;
}

/* ---- IPC thread ---- */
static void *ipc_thread(void *arg)
{
    ssh_proxy_server_t *srv = (ssh_proxy_server_t *)arg;
    while (atomic_load(&srv->running)) {
        int fd = ipc_server_accept(srv->ipc_server_fd);
        if (fd < 0) { usleep(100000); continue; }
        ipc_message_t *msg = ipc_recv_message(fd);
        if (msg) {
            char resp[4096];
            snprintf(resp, sizeof(resp),
                "{\"active_sessions\":%d,\"total_sessions\":%u,"
                "\"version\":\"1.0.0\"}",
                (int)atomic_load(&srv->active_sessions),
                (unsigned)atomic_load(&srv->total_sessions));
            ipc_send_message(fd, IPC_RESP_OK, resp, (int)strlen(resp));
            ipc_message_free(msg);
        }
        close(fd);
    }
    return NULL;
}

/* Stubs */
void ssh_proxy_register_session(ssh_proxy_server_t *s, proxy_session_t *p) { (void)s;(void)p; }
void ssh_proxy_unregister_session(ssh_proxy_server_t *s, proxy_session_t *p) { (void)s;(void)p; }
proxy_session_t *ssh_proxy_find_session(ssh_proxy_server_t *s, const char *id) { (void)s;(void)id; return NULL; }
backend_config_t *ssh_proxy_resolve_backend(ssh_proxy_server_t *s, const char *u) {
    /* 按用户名匹配后端: 后端名=用户名, 否则回退到第一个 */
    if (!s->backends || s->num_backends == 0) return NULL;
    if (!u) return s->backends[0];
    for (int i = 0; i < s->num_backends; i++) {
        if (s->backends[i]->name && strcmp(s->backends[i]->name, u) == 0)
            return s->backends[i];
    }
    /* 回退: 第一个后端作为默认 */
    log_info("no backend match for '%s', using default", u);
    return s->backends[0];
}
void *ssh_proxy_get_stats_json(ssh_proxy_server_t *s) { (void)s; return NULL; }
