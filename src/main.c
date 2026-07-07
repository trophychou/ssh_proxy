/**
 * main.c - SSH Proxy entry point
 *
 * Supports two modes:
 *   1. ssh_proxy_main  - The SSH proxy daemon (default)
 *   2. ssh_proxy_web   - The web management server
 *
 * Usage:
 *   ssh_proxy_main [-c config_file]
 *   ssh_proxy_web   [-c config_file]
 *
 * The process role is determined by the executable name (argv[0]).
 */
#include "common.h"
#include "config.h"
#include "ssh_proxy.h"
#include "ssh_session.h"
#include "auth.h"
#include "filter_engine.h"
#include "ipc.h"
#include "web_server.h"
#include "logger.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <getopt.h>

#ifdef PLATFORM_LINUX
#include <unistd.h>
#endif

/* Daemon mode only on Linux */
#ifdef PLATFORM_LINUX
  #define HAVE_DAEMON 1
#else
  #define HAVE_DAEMON 0
  #define SIGPIPE 13  /* Not defined on MinGW */
#endif

/* ================================================================
 * Usage
 * ================================================================ */

static void print_usage(const char *prog)
{
    fprintf(stderr,
        "SSH Proxy Server v" SSH_PROXY_VERSION "\n"
        "\n"
        "Usage: %s [options]\n"
        "\n"
        "Options:\n"
        "  -c, --config FILE    Configuration file (default: ./config/ssh_proxy.conf)\n"
        "  -p, --proxy          Run as SSH proxy daemon (default)\n"
        "  -w, --web            Run as web management server\n"
        "  -d, --daemon         Run as daemon (fork to background)\n"
        "  -h, --help           Show this help message\n"
        "  -v, --version        Show version information\n"
        "\n"
        "When invoked as 'ssh_proxy_main', runs as proxy daemon.\n"
        "When invoked as 'ssh_proxy_web', runs as web management server.\n",
        prog);
}

static void print_version(void)
{
    printf("SSH Proxy Server v" SSH_PROXY_VERSION "\n"
           "A multi-threaded SSH proxy with command filtering.\n");
}

/* ================================================================
 * Proxy daemon entry
 * ================================================================ */

#ifdef PROCESS_PROXY
static int run_proxy_daemon(const char *config_path, bool daemonize)
{
    proxy_config_t       cfg;
    ssh_proxy_server_t   srv;

    /* Daemonize if requested (Linux only) */
    if (daemonize) {
#if HAVE_DAEMON
        pid_t pid = fork();
        if (pid < 0) {
            perror("fork");
            return 1;
        }
        if (pid > 0) {
            /* Parent exits */
            printf("SSH proxy daemon started (PID: %d)\n", pid);
            return 0;
        }
        /* Child continues */
        setsid();
        /* Close standard fds */
        freopen("/dev/null", "r", stdin);
        freopen("/dev/null", "w", stdout);
        freopen("/dev/null", "w", stderr);
#else
        fprintf(stderr, "Daemon mode is not supported on Windows.\n");
        return 1;
#endif
    }

    /* Load configuration */
    memset(&cfg, 0, sizeof(cfg));
    if (config_load(config_path, &cfg) != 0) {
        fprintf(stderr, "Failed to load configuration from '%s'\n",
                config_path);
        return 1;
    }

    /* Initialize logger */
    logger_open(cfg.log_file, cfg.log_level);

    log_info("============================================");
    log_info("SSH Proxy Server v" SSH_PROXY_VERSION " starting");
    log_info("Config: %s", config_path);
    log_info("Listen: %s:%d", cfg.listen_address, cfg.listen_port);
    log_info("============================================");

    /* Initialize proxy server */
    int rc = ssh_proxy_init(&srv, &cfg);
    if (rc != 0) {
        log_fatal("failed to initialize SSH proxy server");
        logger_close();
        return 1;
    }

    /* Run event loop (blocks until shutdown) */
    rc = ssh_proxy_run(&srv);

    log_info("SSH proxy server shutting down (rc=%d)", rc);

    /* Cleanup */
    ssh_proxy_stop(&srv);
    audit_log_close();
    logger_close();

    return rc == 0 ? 0 : 1;
}
#endif /* PROCESS_PROXY */

/* ================================================================
 * Web server entry
 * ================================================================ */

#ifdef PROCESS_WEB
static int run_web_server(const char *config_path)
{
    proxy_config_t cfg;
    web_server_t  *ws;
    int ipc_fd;

    /* Load configuration */
    memset(&cfg, 0, sizeof(cfg));
    if (config_load(config_path, &cfg) != 0) {
        fprintf(stderr, "Failed to load configuration from '%s'\n",
                config_path);
        return 1;
    }

    /* Initialize logger */
    logger_open(NULL, cfg.log_level);  /* web server logs to stderr */

    log_info("SSH Proxy Web Server v" SSH_PROXY_VERSION " starting");
    log_info("Web UI: http://%s:%d", cfg.web_bind_address, cfg.web_port);

    /* Connect to proxy via IPC */
    ipc_fd = ipc_client_connect(cfg.ipc_socket_path);
    if (ipc_fd < 0) {
        log_warn("could not connect to proxy IPC at '%s' -- "
                 "running without proxy data", cfg.ipc_socket_path);
        /* Continue anyway; API calls will return errors */
    }

    /* Create and run web server */
    ws = web_server_create(cfg.web_bind_address, cfg.web_port,
                           cfg.web_static_dir, ipc_fd);
    if (!ws) {
        log_fatal("failed to create web server");
        if (ipc_fd >= 0) ipc_client_disconnect(ipc_fd);
        logger_close();
        return 1;
    }

    int rc = web_server_run(ws);

    web_server_destroy(ws);

    if (ipc_fd >= 0)
        ipc_client_disconnect(ipc_fd);

    logger_close();

    return rc == 0 ? 0 : 1;
}
#endif /* PROCESS_WEB */

/* ================================================================
 * Entry point
 * ================================================================ */

int main(int argc, char *argv[])
{
    const char *config_path = "./config/ssh_proxy.conf";
    bool run_as_web = false;
    bool daemonize = false;

    /* Determine process role from executable name */
    {
        const char *prog = strrchr(argv[0], '/');
        if (!prog) prog = argv[0];
        else prog++;

        if (strstr(prog, "web") || strstr(prog, "Web")) {
            run_as_web = true;
        }
    }

    /* Parse command line options */
    static struct option long_opts[] = {
        { "config",  required_argument, NULL, 'c' },
        { "proxy",   no_argument,       NULL, 'p' },
        { "web",     no_argument,       NULL, 'w' },
        { "daemon",  no_argument,       NULL, 'd' },
        { "help",    no_argument,       NULL, 'h' },
        { "version", no_argument,       NULL, 'v' },
        { NULL,      0,                 NULL,  0  }
    };

    int opt;
    while ((opt = getopt_long(argc, argv, "c:pwdhv", long_opts, NULL)) != -1) {
        switch (opt) {
        case 'c':
            config_path = optarg;
            break;
        case 'p':
            run_as_web = false;
            break;
        case 'w':
            run_as_web = true;
            break;
        case 'd':
            daemonize = true;
            break;
        case 'h':
            print_usage(argv[0]);
            return 0;
        case 'v':
            print_version();
            return 0;
        default:
            print_usage(argv[0]);
            return 1;
        }
    }

    /* Signal handling: ignore SIGPIPE */
    signal(SIGPIPE, SIG_IGN);

    /* Seed random number generator */
    srand((unsigned int)(time(NULL) ^ (long)getpid()));

    if (run_as_web) {
#ifdef PROCESS_WEB
        return run_web_server(config_path);
#else
        fprintf(stderr, "Web server not compiled in this binary. Use ssh_proxy_web.\n");
        return 1;
#endif
    } else {
#ifdef PROCESS_PROXY
        return run_proxy_daemon(config_path, daemonize);
#else
        fprintf(stderr, "Proxy daemon not compiled in this binary. Use ssh_proxy_main.\n");
        return 1;
#endif
    }
}
