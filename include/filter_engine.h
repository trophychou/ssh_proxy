/**
 * filter_engine.h - Command filtering engine
 *
 * Evaluates intercepted commands against a set of configurable rules.
 * Rules are loaded from a JSON file and can be reloaded at runtime.
 *
 * Rule format (JSON):
 * {
 *   "id": "rule-001",
 *   "name": "Block dangerous commands",
 *   "pattern": "^rm\\s+.*-rf\\s+/",
 *   "match_type": "regex",       // "exact", "regex", "glob"
 *   "action": "deny",             // "allow", "deny", "warn", "log"
 *   "message": "Command blocked by policy.",
 *   "target_users": "*",
 *   "target_backends": "*",
 *   "priority": 100,
 *   "enabled": true
 * }
 */
#ifndef FILTER_ENGINE_H
#define FILTER_ENGINE_H

#include "common.h"
#include <regex.h>

/* Forward declarations */
struct ssh_proxy_server;
struct proxy_session;

/* ================================================================
 * Compiled filter rule
 * ================================================================ */

typedef struct filter_rule {
    char           *id;
    char           *name;
    char           *pattern_raw;       /* original pattern string */
    match_type_t    match_type;
    filter_action_t action;
    char           *message;           /* message shown to user */

    /* Compiled matchers */
    regex_t         compiled_regex;    /* valid when match_type == MATCH_REGEX */
    bool            regex_compiled;
    char           *glob_pattern;      /* copy for fnmatch() */

    /* Scope selectors (NULL or "*" = all) */
    char          **target_users;      /* array of glob patterns */
    int             num_target_users;
    char          **target_backends;   /* array of glob patterns */
    int             num_target_backends;

    int             priority;          /* higher = checked first */
    bool            enabled;

    /* Reserved for linked list use during reload */
    struct filter_rule *next;
} filter_rule_t;

/* ================================================================
 * Public API
 * ================================================================ */

/**
 * Initialize the filter engine and load rules from the configured file.
 * Returns 0 on success, -1 on failure.
 */
int filter_engine_init(struct ssh_proxy_server *srv);

/**
 * Reload filter rules from the configured file at runtime.
 * The new rules are atomically swapped in; sessions in progress
 * will use the new rules for subsequent commands.
 * Returns 0 on success, -1 on failure.
 */
int filter_engine_reload(struct ssh_proxy_server *srv);

/**
 * Check a command against all active rules.
 *
 * @param srv         The proxy server (for rule list access)
 * @param session     The current session (for user/backend scope check)
 * @param command     The intercepted command text
 * @param out_message If non-NULL and a rule matches (deny/warn),
 *                    this will be set to the rule's message string.
 *                    Caller must free with free().
 *
 * @return The filter action to take (FILTER_ALLOW, DENY, WARN, or LOG).
 *         If no rule matches, returns FILTER_ALLOW.
 */
filter_action_t filter_engine_check(struct ssh_proxy_server *srv,
                                     struct proxy_session *session,
                                     const char *command,
                                     char **out_message);

/**
 * Destroy the filter engine and free all rules.
 */
void filter_engine_destroy(struct ssh_proxy_server *srv);

/**
 * Load filter rules from a JSON file. Used by config.c as well.
 * Returns 0 on success. On success, *out points to a newly allocated
 * array and *count is set.
 */
int filter_rules_load_from_file(const char *path, filter_rule_t ***out,
                                 int *count);

/**
 * Free a filter rules array and all contained rules.
 */
void filter_rules_free_rules(filter_rule_t **rules, int count);

#endif /* FILTER_ENGINE_H */
