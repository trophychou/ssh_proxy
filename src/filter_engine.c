/**
 * filter_engine.c - Command filtering engine implementation
 *
 * Loads filter rules from a JSON configuration file, compiles regex
 * patterns, and evaluates intercepted commands against all active rules.
 * Rules are checked in priority order; the first match wins.
 */
#include "filter_engine.h"
#include "ssh_proxy.h"
#include "ssh_session.h"
#include "logger.h"
#include <jansson.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#ifndef PLATFORM_WINDOWS
#include <fnmatch.h>
#endif

#ifdef PLATFORM_WINDOWS
/* Simple fnmatch replacement for Windows */
#define FNM_CASEFOLD  0x01
#define FNM_PATHNAME  0x02
#define FNM_NOESCAPE  0x04

static int fnmatch(const char *pattern, const char *string, int flags)
{
    const char *p = pattern, *s = string;
    const char *mp = NULL, *ms = NULL;

    (void)flags;  /* simplified: always case-insensitive on Windows */

    while (*s) {
        if (*p == '*') {
            mp = p++;
            ms = s;
        } else if (*p == '?' || tolower((unsigned char)*p) == tolower((unsigned char)*s)) {
            p++; s++;
        } else if (mp) {
            p = mp + 1;
            s = ++ms;
        } else {
            return 1;  /* FNM_NOMATCH */
        }
    }
    while (*p == '*') p++;
    return (*p == '\0') ? 0 : 1;
}
#endif

/* ================================================================
 * Forward declarations
 * ================================================================ */

static int  rule_compile(filter_rule_t *rule);
static void rule_free(filter_rule_t *rule);
static bool rule_matches_scope(char **patterns, int count, const char *value);
static bool rule_matches_command(const filter_rule_t *rule, const char *command);
static int  parse_filter_rule(json_t *obj, filter_rule_t *rule);
static int  rule_cmp_priority(const void *a, const void *b);

/* ================================================================
 * Stub implementations for config.c compatibility
 * ================================================================ */

/* Re-implement the stub from config.c with the real implementation */
#undef  filter_rules_load
#define filter_rules_load filter_rules_load_from_file

/* ================================================================
 * Engine lifecycle
 * ================================================================ */

int filter_engine_init(ssh_proxy_server_t *srv)
{
    if (!srv)
        return -1;

    srv->rules = NULL;
    srv->num_rules = 0;
    srv->rules_capacity = 0;

    if (srv->config.filter_rules_file) {
        int rc = filter_rules_load(srv->config.filter_rules_file,
                                    &srv->rules, &srv->num_rules);
        if (rc != 0) {
            log_warn("no filter rules loaded from '%s' (continuing without filtering)",
                     srv->config.filter_rules_file);
            srv->rules = NULL;
            srv->num_rules = 0;
        }
    }

    log_info("filter engine initialized (%d rules active)", srv->num_rules);
    return 0;
}

void filter_engine_destroy(ssh_proxy_server_t *srv)
{
    if (!srv)
        return;

    pthread_rwlock_wrlock(&srv->rules_lock);

    if (srv->rules) {
        for (int i = 0; i < srv->num_rules; i++) {
            rule_free(srv->rules[i]);
        }
        free(srv->rules);
        srv->rules = NULL;
    }
    srv->num_rules = 0;
    srv->rules_capacity = 0;

    pthread_rwlock_unlock(&srv->rules_lock);

    log_info("filter engine destroyed");
}

int filter_engine_reload(ssh_proxy_server_t *srv)
{
    filter_rule_t **new_rules = NULL;
    int new_count = 0;
    int rc;

    if (!srv || !srv->config.filter_rules_file)
        return -1;

    log_info("reloading filter rules from '%s'...",
             srv->config.filter_rules_file);

    rc = filter_rules_load(srv->config.filter_rules_file,
                            &new_rules, &new_count);
    if (rc != 0) {
        log_error("failed to reload filter rules");
        return -1;
    }

    /* Sort by priority descending */
    qsort(new_rules, (size_t)new_count, sizeof(filter_rule_t *),
          rule_cmp_priority);

    /* Atomic swap */
    pthread_rwlock_wrlock(&srv->rules_lock);

    filter_rule_t **old_rules = srv->rules;
    int old_count = srv->num_rules;

    srv->rules = new_rules;
    srv->num_rules = new_count;
    srv->rules_capacity = new_count;

    pthread_rwlock_unlock(&srv->rules_lock);

    /* Free old rules */
    if (old_rules) {
        for (int i = 0; i < old_count; i++) {
            rule_free(old_rules[i]);
        }
        free(old_rules);
    }

    log_info("filter rules reloaded: %d rules active (was %d)",
             new_count, old_count);
    return 0;
}

/* ================================================================
 * Command checking
 * ================================================================ */

filter_action_t filter_engine_check(ssh_proxy_server_t *srv,
                                     proxy_session_t *session,
                                     const char *command,
                                     char **out_message)
{
    int i;

    if (out_message)
        *out_message = NULL;

    if (!srv || !command || srv->num_rules == 0)
        return FILTER_ALLOW;

    /* Acquire read lock */
    pthread_rwlock_rdlock(&srv->rules_lock);

    filter_action_t result = FILTER_ALLOW;

    /* Rules are sorted by priority descending; first match wins */
    for (i = 0; i < srv->num_rules; i++) {
        filter_rule_t *rule = srv->rules[i];

        if (!rule->enabled)
            continue;

        /* Check user scope */
        if (!rule_matches_scope(rule->target_users, rule->num_target_users,
                                session ? session->client_username : NULL))
            continue;

        /* Check backend scope */
        if (!rule_matches_scope(rule->target_backends,
                                rule->num_target_backends,
                                (session && session->backend) ? session->backend->name : NULL))
            continue;

        /* Check command pattern */
        if (!rule_matches_command(rule, command))
            continue;

        /* Match found! */
        result = rule->action;
        if (out_message && rule->message) {
            *out_message = strdup(rule->message);
        }

        log_debug("filter: rule '%s' (prio=%d) matched command \"%s\" -> %d",
                  rule->name, rule->priority, command, result);
        break;
    }

    pthread_rwlock_unlock(&srv->rules_lock);

    /* Default: ALLOW */
    return result;
}

/* ================================================================
 * Rule loading from JSON file
 * ================================================================ */

int filter_rules_load_from_file(const char *path, filter_rule_t ***out,
                                 int *count)
{
    json_t *root;
    json_error_t error;
    int i, n;
    filter_rule_t **result;

    if (!path || !out || !count)
        return -1;

    *out = NULL;
    *count = 0;

    root = json_load_file(path, 0, &error);
    if (!root) {
        log_error("failed to load filter rules '%s': line %d: %s",
                  path, error.line, error.text);
        return -1;
    }

    if (!json_is_array(root)) {
        log_error("filter rules file '%s' must contain a JSON array", path);
        json_decref(root);
        return -1;
    }

    n = (int)json_array_size(root);
    if (n == 0) {
        json_decref(root);
        return 0;
    }

    result = calloc((size_t)n, sizeof(filter_rule_t *));
    if (!result) {
        json_decref(root);
        return -1;
    }

    int loaded = 0;
    for (i = 0; i < n; i++) {
        json_t *elem = json_array_get(root, i);
        result[loaded] = calloc(1, sizeof(filter_rule_t));
        if (!result[loaded]) {
            continue;
        }

        if (parse_filter_rule(elem, result[loaded]) == 0) {
            loaded++;
        } else {
            rule_free(result[loaded]);
            result[loaded] = NULL;
        }
    }

    json_decref(root);

    /* Sort by priority descending */
    qsort(result, (size_t)loaded, sizeof(filter_rule_t *), rule_cmp_priority);

    *out = result;
    *count = loaded;
    log_info("loaded %d filter rules from '%s'", loaded, path);
    return 0;
}

/* ================================================================
 * Rule parsing from JSON object
 * ================================================================ */

static int parse_filter_rule(json_t *obj, filter_rule_t *rule)
{
    const char *action_str;
    const char *match_str;

    /* Required fields */
    rule->id = strdup(json_string_value(json_object_get(obj, "id")));
    if (!rule->id) {
        log_error("filter rule missing 'id' field");
        return -1;
    }

    rule->name = strdup(json_string_value(json_object_get(obj, "name")));
    if (!rule->name)
        rule->name = strdup(rule->id);

    rule->pattern_raw = strdup(json_string_value(json_object_get(obj, "pattern")));
    if (!rule->pattern_raw) {
        log_error("filter rule '%s' missing 'pattern' field", rule->id);
        return -1;
    }

    /* Match type */
    match_str = json_string_value(json_object_get(obj, "match_type"));
    if (!match_str || strcmp(match_str, "regex") == 0) {
        rule->match_type = MATCH_REGEX;
    } else if (strcmp(match_str, "exact") == 0) {
        rule->match_type = MATCH_EXACT;
    } else if (strcmp(match_str, "glob") == 0) {
        rule->match_type = MATCH_GLOB;
        rule->glob_pattern = strdup(rule->pattern_raw);
    } else {
        rule->match_type = MATCH_REGEX;
    }

    /* Action */
    action_str = json_string_value(json_object_get(obj, "action"));
    if (!action_str)
        action_str = "log";

    if (strcmp(action_str, "deny") == 0)
        rule->action = FILTER_DENY;
    else if (strcmp(action_str, "warn") == 0)
        rule->action = FILTER_WARN;
    else if (strcmp(action_str, "log") == 0)
        rule->action = FILTER_LOG;
    else
        rule->action = FILTER_ALLOW;

    /* Message */
    rule->message = strdup(json_string_value(json_object_get(obj, "message")));
    if (!rule->message)
        rule->message = NULL;

    /* Priority */
    rule->priority = (int)json_integer_value(json_object_get(obj, "priority"));

    /* Enabled */
    json_t *en = json_object_get(obj, "enabled");
    rule->enabled = en ? json_is_true(en) : true;

    /* Target users scope */
    {
        json_t *users = json_object_get(obj, "target_users");
        if (users && json_is_string(users)) {
            const char *u = json_string_value(users);
            if (u && strcmp(u, "*") != 0) {
                /* Parse comma-separated list */
                char *cpy = strdup(u);
                char *tok = strtok(cpy, ",");
                int cnt = 0;
                while (tok) {
                    cnt++;
                    tok = strtok(NULL, ",");
                }
                free(cpy);

                rule->target_users = calloc((size_t)cnt, sizeof(char *));
                rule->num_target_users = cnt;

                cpy = strdup(u);
                tok = strtok(cpy, ",");
                int idx = 0;
                while (tok && idx < cnt) {
                    /* Trim whitespace */
                    while (isspace((unsigned char)*tok)) tok++;
                    char *end = tok + strlen(tok) - 1;
                    while (end > tok && isspace((unsigned char)*end)) {
                        *end = '\0'; end--;
                    }
                    rule->target_users[idx++] = strdup(tok);
                    tok = strtok(NULL, ",");
                }
                free(cpy);
            }
        }
    }

    /* Target backends scope */
    {
        json_t *bes = json_object_get(obj, "target_backends");
        if (bes && json_is_string(bes)) {
            const char *b = json_string_value(bes);
            if (b && strcmp(b, "*") != 0) {
                char *cpy = strdup(b);
                char *tok = strtok(cpy, ",");
                int cnt = 0;
                while (tok) { cnt++; tok = strtok(NULL, ","); }
                free(cpy);

                rule->target_backends = calloc((size_t)cnt, sizeof(char *));
                rule->num_target_backends = cnt;

                cpy = strdup(b);
                tok = strtok(cpy, ",");
                int idx = 0;
                while (tok && idx < cnt) {
                    while (isspace((unsigned char)*tok)) tok++;
                    char *end = tok + strlen(tok) - 1;
                    while (end > tok && isspace((unsigned char)*end)) {
                        *end = '\0'; end--;
                    }
                    rule->target_backends[idx++] = strdup(tok);
                    tok = strtok(NULL, ",");
                }
                free(cpy);
            }
        }
    }

    /* Compile the matcher */
    if (rule_compile(rule) != 0) {
        log_warn("filter rule '%s': failed to compile pattern '%s'",
                 rule->id, rule->pattern_raw);
        /* Don't fail; the rule will just never match */
    }

    return 0;
}

/* ================================================================
 * Rule compilation
 * ================================================================ */

static int rule_compile(filter_rule_t *rule)
{
    if (!rule)
        return -1;

    switch (rule->match_type) {
    case MATCH_REGEX: {
        int rc = regcomp(&rule->compiled_regex, rule->pattern_raw,
                         REG_EXTENDED | REG_NOSUB | REG_ICASE);
        if (rc != 0) {
            char errbuf[256];
            regerror(rc, &rule->compiled_regex, errbuf, sizeof(errbuf));
            log_error("regex compile error '%s': %s",
                      rule->pattern_raw, errbuf);
            return -1;
        }
        rule->regex_compiled = true;
        break;
    }
    case MATCH_GLOB:
        rule->glob_pattern = strdup(rule->pattern_raw);
        break;
    case MATCH_EXACT:
        /* No compilation needed */
        break;
    }

    return 0;
}

/* ================================================================
 * Rule destruction
 * ================================================================ */

static void rule_free(filter_rule_t *rule)
{
    int i;

    if (!rule)
        return;

    SAFE_FREE(rule->id);
    SAFE_FREE(rule->name);
    SAFE_FREE(rule->pattern_raw);
    SAFE_FREE(rule->message);
    SAFE_FREE(rule->glob_pattern);

    if (rule->regex_compiled) {
        regfree(&rule->compiled_regex);
        rule->regex_compiled = false;
    }

    if (rule->target_users) {
        for (i = 0; i < rule->num_target_users; i++) {
            SAFE_FREE(rule->target_users[i]);
        }
        SAFE_FREE(rule->target_users);
    }

    if (rule->target_backends) {
        for (i = 0; i < rule->num_target_backends; i++) {
            SAFE_FREE(rule->target_backends[i]);
        }
        SAFE_FREE(rule->target_backends);
    }

    free(rule);
}

void filter_rules_free_rules(filter_rule_t **rules, int count)
{
    int i;
    if (!rules)
        return;
    for (i = 0; i < count; i++) {
        rule_free(rules[i]);
    }
    free(rules);
}

/* ================================================================
 * Rule matching helpers
 * ================================================================ */

static bool rule_matches_scope(char **patterns, int count, const char *value)
{
    /* NULL or empty patterns means "match all" */
    if (!patterns || count == 0 || !value)
        return true;

    for (int i = 0; i < count; i++) {
        if (patterns[i] && fnmatch(patterns[i], value, FNM_CASEFOLD) == 0)
            return true;
    }

    return false;
}

static bool rule_matches_command(const filter_rule_t *rule, const char *command)
{
    if (!rule || !command)
        return false;

    switch (rule->match_type) {
    case MATCH_EXACT:
        return strcmp(rule->pattern_raw, command) == 0;

    case MATCH_GLOB:
        if (!rule->glob_pattern)
            return false;
        return fnmatch(rule->glob_pattern, command,
                       FNM_CASEFOLD | FNM_PATHNAME) == 0;

    case MATCH_REGEX:
        if (!rule->regex_compiled)
            return false;
        return regexec(&rule->compiled_regex, command, 0, NULL, 0) == 0;

    default:
        return false;
    }
}

/* ================================================================
 * Rule sort comparator (priority descending)
 * ================================================================ */

static int rule_cmp_priority(const void *a, const void *b)
{
    const filter_rule_t *ra = *(const filter_rule_t **)a;
    const filter_rule_t *rb = *(const filter_rule_t **)b;

    if (!ra && !rb) return 0;
    if (!ra) return 1;
    if (!rb) return -1;

    /* Higher priority first */
    return rb->priority - ra->priority;
}
