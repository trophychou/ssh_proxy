/**
 * ssh_compat.h - libssh version compatibility layer
 *
 * Handles API differences between libssh 0.9.x and 0.12.x
 */
#ifndef SSH_COMPAT_H
#define SSH_COMPAT_H

#include <libssh/libssh.h>
#include <libssh/libssh_version.h>

/* Detect libssh version */
#if LIBSSH_VERSION_MAJOR == 0 && LIBSSH_VERSION_MINOR >= 10
  #define LIBSSH_API_V12  1
#else
  #define LIBSSH_API_V12  0
#endif

/* ---- Compatibility macros ---- */

#if LIBSSH_API_V12
  /* libssh 0.10+ removed ssh_set_fd; fd is set through
   * ssh_bind_accept_fd() or ssh_connect(). */
  static inline void ssh_set_fd(ssh_session session, socket_t fd)
  {
      (void)session;
      (void)fd;
      /* fd is set by ssh_bind_accept_fd or ssh_connect */
  }

  /* SSH_OPTIONS_NONBLOCKING was removed; use ssh_set_blocking() */
  #define SSH_OPTIONS_NONBLOCKING  0xFFFF  /* dummy, not used */

  static inline int ssh_options_set_nonblocking(ssh_session session)
  {
      ssh_set_blocking(session, 0);
      return 0;
  }
#else
  static inline int ssh_options_set_nonblocking(ssh_session session)
  {
      int zero = 1;
      return ssh_options_set(session, SSH_OPTIONS_NONBLOCKING, &zero);
  }
#endif

/* ssh_set_userdata / ssh_get_userdata -- available in all versions via
 * ssh_set_message_userdata() or similar. We use the channel userdata. */

#endif /* SSH_COMPAT_H */
