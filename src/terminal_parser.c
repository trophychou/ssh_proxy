/**
 * terminal_parser.c - VT100/ANSI terminal escape sequence parser
 *
 * Parses bidirectional terminal byte streams to:
 * 1. Build the user's input line from client keystrokes
 * 2. Handle editing keystrokes (backspace, arrows, delete, etc.)
 * 3. Detect command submission on CR/LF
 * 4. Parse escape sequences to track cursor position and edits
 * 5. Detect shell prompts in backend output to reset state
 */
#include "terminal_parser.h"
#include "logger.h"
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

/* ================================================================
 * Internal helpers
 * ================================================================ */

static void terminal_insert_char(terminal_parser_t *tp, char c);
static void terminal_parse_escape_byte(terminal_parser_t *tp, unsigned char c);
static void terminal_parse_csi(terminal_parser_t *tp, char final_byte);
static void terminal_kill_word(terminal_parser_t *tp);
static void strip_ansi_sequences(const char *src, char *dst, size_t dst_size);
static void terminal_submit_command(terminal_parser_t *tp);

/* ================================================================
 * Create / Destroy
 * ================================================================ */

terminal_parser_t *terminal_parser_create(void)
{
    terminal_parser_t *tp;

    tp = calloc(1, sizeof(*tp));
    if (!tp)
        return NULL;

    tp->input_cap = 1024;
    tp->input_line = malloc((size_t)tp->input_cap);
    if (!tp->input_line) {
        free(tp);
        return NULL;
    }
    tp->input_line[0] = '\0';
    tp->input_len = 0;
    tp->cursor_pos = 0;
    tp->state = TSTATE_NORMAL;
    tp->at_prompt = true;

    return tp;
}

void terminal_parser_destroy(terminal_parser_t *tp)
{
    if (!tp)
        return;

    if (tp->prompt_compiled) {
        regfree(&tp->prompt_regex);
    }
    SAFE_FREE(tp->input_line);
    SAFE_FREE(tp);
}

/* ================================================================
 * Configuration
 * ================================================================ */

int terminal_parser_set_prompt(terminal_parser_t *tp, const char *regex_pattern)
{
    if (!tp || !regex_pattern)
        return -1;

    if (tp->prompt_compiled) {
        regfree(&tp->prompt_regex);
        tp->prompt_compiled = false;
    }

    strncpy(tp->prompt_pattern, regex_pattern, sizeof(tp->prompt_pattern) - 1);
    tp->prompt_pattern[sizeof(tp->prompt_pattern) - 1] = '\0';

    int rc = regcomp(&tp->prompt_regex, regex_pattern,
                     REG_EXTENDED | REG_NOSUB);
    if (rc != 0) {
        char errbuf[256];
        regerror(rc, &tp->prompt_regex, errbuf, sizeof(errbuf));
        log_error("invalid prompt regex '%s': %s", regex_pattern, errbuf);
        return -1;
    }

    tp->prompt_compiled = true;
    log_debug("prompt regex compiled: '%s'", regex_pattern);
    return 0;
}

void terminal_parser_set_callback(terminal_parser_t *tp,
                                   terminal_command_cb cb, void *userdata)
{
    if (!tp)
        return;
    tp->on_command = cb;
    tp->userdata = userdata;
}

/* ================================================================
 * Reset
 * ================================================================ */

void terminal_parser_reset(terminal_parser_t *tp)
{
    if (!tp)
        return;

    tp->input_len = 0;
    tp->cursor_pos = 0;
    tp->input_line[0] = '\0';
    tp->state = TSTATE_NORMAL;
    tp->esc_param_len = 0;
    tp->at_prompt = true;
}

const char *terminal_parser_get_current_line(terminal_parser_t *tp)
{
    if (!tp)
        return NULL;

    tp->input_line[tp->input_len] = '\0';
    return tp->input_line;
}

/* ================================================================
 * Input processing (client -> backend)
 * ================================================================ */

void terminal_parser_process_input(terminal_parser_t *tp,
                                    const uint8_t *data, int len)
{
    int i;

    if (!tp || !data || len <= 0)
        return;

    for (i = 0; i < len; i++) {
        unsigned char c = data[i];

        /* If we're inside an escape sequence, handle it */
        if (tp->state != TSTATE_NORMAL) {
            terminal_parse_escape_byte(tp, c);
            continue;
        }

        /* Normal character processing */
        switch (c) {
        case 0x0D:  /* CR - carriage return (command submission) */
            terminal_submit_command(tp);
            break;

        case 0x0A:  /* LF - line feed (often follows CR) */
            /* If there's accumulated input, it was submitted on CR */
            break;

        case 0x7F:  /* DEL / backspace */
        case 0x08:  /* BS */
            /* Delete character before cursor */
            if (tp->cursor_pos > 0) {
                memmove(&tp->input_line[tp->cursor_pos - 1],
                        &tp->input_line[tp->cursor_pos],
                        (size_t)(tp->input_len - tp->cursor_pos));
                tp->input_len--;
                tp->cursor_pos--;
            }
            break;

        case 0x15:  /* Ctrl+U - kill line from cursor to beginning */
            if (tp->cursor_pos == tp->input_len) {
                /* Kill whole line */
                tp->input_len = 0;
                tp->cursor_pos = 0;
            } else {
                memmove(tp->input_line,
                        &tp->input_line[tp->cursor_pos],
                        (size_t)(tp->input_len - tp->cursor_pos));
                tp->input_len -= tp->cursor_pos;
                tp->cursor_pos = 0;
            }
            break;

        case 0x17:  /* Ctrl+W - kill word before cursor */
            terminal_kill_word(tp);
            break;

        case 0x03:  /* Ctrl+C - interrupt */
            /* Discard current line */
            tp->input_len = 0;
            tp->cursor_pos = 0;
            tp->at_prompt = true;
            break;

        case 0x04:  /* Ctrl+D - EOF on empty line */
            if (tp->input_len == 0) {
                /* This is an EOF signal, not a command */
            }
            break;

        case 0x09:  /* TAB - completion (ignore for command capture) */
            break;

        case 0x1B:  /* ESC - start of escape sequence */
            tp->state = TSTATE_ESC;
            tp->esc_param_len = 0;
            tp->esc_intermediate = 0;
            tp->esc_private = false;
            break;

        default:
            /* Printable ASCII and extended characters */
            if (c >= 0x20 && c <= 0x7E) {
                terminal_insert_char(tp, (char)c);
            }
            /* Also accept UTF-8 continuation bytes */
            else if (c >= 0x80) {
                terminal_insert_char(tp, (char)c);
            }
            break;
        }
    }
}

/* ================================================================
 * Output processing (backend -> client) - prompt detection
 * ================================================================ */

void terminal_parser_process_output(terminal_parser_t *tp,
                                     const uint8_t *data, int len)
{
    int i;

    if (!tp || !data || len <= 0)
        return;

    /* Also process escape sequences in output (for alternate screen
     * detection and prompt detection) */
    for (i = 0; i < len; i++) {
        unsigned char c = data[i];

        if (tp->state != TSTATE_NORMAL) {
            terminal_parse_escape_byte(tp, c);
            continue;
        }

        if (c == 0x1B) {
            tp->state = TSTATE_ESC;
            tp->esc_param_len = 0;
            continue;
        }

        /* Build output line for prompt detection */
        if (c == '\n' || c == '\r') {
            if (tp->last_output_len > 0) {
                tp->last_output_line[tp->last_output_len] = '\0';

                /* Strip ANSI codes and test against prompt regex */
                if (tp->prompt_compiled) {
                    char clean[TERM_LAST_LINE_MAX];
                    strip_ansi_sequences(tp->last_output_line,
                                         clean, sizeof(clean));

                    if (regexec(&tp->prompt_regex, clean, 0, NULL, 0) == 0) {
                        tp->at_prompt = true;
                        /* Reset input state for next command */
                        tp->input_len = 0;
                        tp->cursor_pos = 0;
                    }
                }
                tp->last_output_len = 0;
            }
        } else if (tp->last_output_len < TERM_LAST_LINE_MAX - 1) {
            tp->last_output_line[tp->last_output_len++] = (char)c;
        }
    }
}

/* ================================================================
 * Internal: Character insertion
 * ================================================================ */

static void terminal_insert_char(terminal_parser_t *tp, char c)
{
    /* Grow buffer if needed */
    if (tp->input_len + 2 >= tp->input_cap) {
        int new_cap = tp->input_cap * 2;
        if (new_cap > TERM_INPUT_MAX)
            new_cap = TERM_INPUT_MAX;

        char *new_buf = realloc(tp->input_line, (size_t)new_cap);
        if (!new_buf)
            return;

        tp->input_line = new_buf;
        tp->input_cap = new_cap;
    }

    if (tp->input_len >= TERM_INPUT_MAX - 1) {
        return;  /* line too long */
    }

    /* Insert at cursor position */
    memmove(&tp->input_line[tp->cursor_pos + 1],
            &tp->input_line[tp->cursor_pos],
            (size_t)(tp->input_len - tp->cursor_pos));
    tp->input_line[tp->cursor_pos] = c;
    tp->input_len++;
    tp->cursor_pos++;
}

/* ================================================================
 * Internal: Escape sequence processing
 * ================================================================ */

static void terminal_parse_escape_byte(terminal_parser_t *tp, unsigned char c)
{
    switch (tp->state) {
    case TSTATE_ESC:
        if (c == '[') {
            tp->state = TSTATE_CSI;
            tp->esc_param_len = 0;
            tp->esc_private = false;
        } else if (c == ']') {
            tp->state = TSTATE_OSC;
            tp->esc_param_len = 0;
        } else if (c == 'P') {
            tp->state = TSTATE_DCS;
            tp->esc_param_len = 0;
        } else if (c >= 0x20 && c <= 0x2F) {
            /* Intermediate character */
            tp->esc_intermediate = (char)c;
        } else {
            /* Single-character escape sequence; ignore */
            tp->state = TSTATE_NORMAL;
        }
        break;

    case TSTATE_CSI:
        if (c == '?') {
            tp->esc_private = true;
        } else if (c >= 0x30 && c <= 0x3F) {
            /* Parameter byte */
            if (tp->esc_param_len < TERM_ESC_PARAMS_MAX - 1) {
                tp->esc_params[tp->esc_param_len++] = (char)c;
            }
        } else if (c >= 0x40 && c <= 0x7E) {
            /* Final byte - dispatch */
            tp->esc_params[tp->esc_param_len] = '\0';
            terminal_parse_csi(tp, (char)c);
            tp->state = TSTATE_NORMAL;
        }
        /* Intermediate bytes (0x20-0x2F) can appear before final byte;
         * we just accumulate them with the params */
        break;

    case TSTATE_OSC:
        /* OSC sequences end with BEL (0x07) or ST (ESC \) */
        if (c == 0x07 || c == 0x9C) {
            tp->state = TSTATE_NORMAL;
        }
        /* Accumulate params but ignore for now */
        break;

    case TSTATE_DCS:
        /* DCS sequences end with ST (ESC \) */
        if (c == 0x9C) {
            tp->state = TSTATE_NORMAL;
        }
        break;

    default:
        tp->state = TSTATE_NORMAL;
        break;
    }
}

static void terminal_parse_csi(terminal_parser_t *tp, char final_byte)
{
    int n;

    switch (final_byte) {
    case 'C':  /* Cursor Forward */
        n = tp->esc_param_len > 0 ? atoi(tp->esc_params) : 1;
        tp->cursor_pos = MIN(tp->cursor_pos + n, tp->input_len);
        break;

    case 'D':  /* Cursor Back */
        n = tp->esc_param_len > 0 ? atoi(tp->esc_params) : 1;
        tp->cursor_pos = MAX(tp->cursor_pos - n, 0);
        break;

    case 'A':  /* Cursor Up (arrow up = history, ignore for line tracking) */
    case 'B':  /* Cursor Down (arrow down = history) */
        break;

    case '~':
        /* Extended key: Delete = ESC[3~, Home = ESC[1~, End = ESC[4~ */
        if (strcmp(tp->esc_params, "3") == 0) {
            /* Delete key - remove char at cursor */
            if (tp->cursor_pos < tp->input_len) {
                memmove(&tp->input_line[tp->cursor_pos],
                        &tp->input_line[tp->cursor_pos + 1],
                        (size_t)(tp->input_len - tp->cursor_pos - 1));
                tp->input_len--;
            }
        } else if (strcmp(tp->esc_params, "1") == 0) {
            /* Home key */
            tp->cursor_pos = 0;
        } else if (strcmp(tp->esc_params, "4") == 0) {
            /* End key */
            tp->cursor_pos = tp->input_len;
        }
        break;

    case 'H':  /* Cursor Position / f (Home) */
    case 'F':
        if (tp->esc_param_len > 0) {
            /* CUP: ESC[row;colH - cursor moved to specific position.
             * For input tracking, we only care about cursor pos within
             * the current input line, so ignore. */
        } else {
            tp->cursor_pos = 0;
        }
        break;

    case 'h':
    case 'l':
        /* Mode set/reset */
        if (tp->esc_private && tp->esc_param_len > 0) {
            if (strcmp(tp->esc_params, "?1049") == 0 ||
                strcmp(tp->esc_params, "1049") == 0) {
                /* Alternate screen buffer */
                tp->in_alternate_screen = (final_byte == 'h');
                log_debug("alternate screen %s",
                          tp->in_alternate_screen ? "enabled" : "disabled");
            }
        }
        break;

    case 'K':
        /* Erase in Line */
        if (strcmp(tp->esc_params, "0") == 0 || tp->esc_param_len == 0) {
            /* Erase from cursor to end of line */
            tp->input_len = tp->cursor_pos;
        } else if (strcmp(tp->esc_params, "2") == 0) {
            /* Erase entire line */
            tp->input_len = 0;
            tp->cursor_pos = 0;
        }
        break;

    default:
        /* Unrecognized CSI sequence; ignore */
        break;
    }
}

/* ================================================================
 * Internal: Kill word
 * ================================================================ */

static void terminal_kill_word(terminal_parser_t *tp)
{
    int pos = tp->cursor_pos;

    /* Skip whitespace backwards */
    while (pos > 0 && isspace((unsigned char)tp->input_line[pos - 1]))
        pos--;

    /* Skip word characters backwards */
    while (pos > 0 && !isspace((unsigned char)tp->input_line[pos - 1]))
        pos--;

    /* Remove the killed word */
    int kill_len = tp->cursor_pos - pos;
    if (kill_len > 0) {
        memmove(&tp->input_line[pos],
                &tp->input_line[tp->cursor_pos],
                (size_t)(tp->input_len - tp->cursor_pos));
        tp->input_len -= kill_len;
        tp->cursor_pos = pos;
    }
}

/* ================================================================
 * Internal: Strip ANSI sequences for prompt detection
 * ================================================================ */

static void strip_ansi_sequences(const char *src, char *dst, size_t dst_size)
{
    const char *p = src;
    char *out = dst;
    char *end = dst + dst_size - 1;

    while (*p && out < end) {
        if (*p == 0x1B) {
            /* Skip the escape sequence */
            p++;
            if (*p == '[') {
                p++;
                /* Skip parameter bytes (0x30-0x3F) and
                 * intermediate bytes (0x20-0x2F) */
                while (*p && ((*p >= 0x20 && *p <= 0x2F) ||
                              (*p >= 0x30 && *p <= 0x3F))) {
                    p++;
                }
                /* Skip final byte (0x40-0x7E) */
                if (*p && *p >= 0x40 && *p <= 0x7E) {
                    p++;
                }
            } else if (*p == ']') {
                /* OSC sequence: skip until BEL or ST */
                p++;
                while (*p && *p != 0x07 && (unsigned char)*p != 0x9C)
                    p++;
                if (*p) p++;
            }
            /* Also strip simple color codes like ESC[m */
        } else {
            *out++ = *p++;
        }
    }
    *out = '\0';
}

/* ================================================================
 * Internal: Submit command
 * ================================================================ */

static void terminal_submit_command(terminal_parser_t *tp)
{
    if (tp->input_len > 0) {
        /* Null-terminate the command */
        tp->input_line[tp->input_len] = '\0';

        /* Trim trailing whitespace */
        while (tp->input_len > 0 &&
               isspace((unsigned char)tp->input_line[tp->input_len - 1])) {
            tp->input_len--;
            tp->input_line[tp->input_len] = '\0';
        }

        /* Trim leading whitespace for callback */
        char *cmd = tp->input_line;
        while (*cmd && isspace((unsigned char)*cmd))
            cmd++;

        if (*cmd && tp->on_command) {
            log_debug("terminal: command submitted: \"%s\"", cmd);
            tp->on_command(tp, cmd, tp->userdata);
        }

        /* Reset for next command */
        tp->input_len = 0;
        tp->cursor_pos = 0;
        tp->at_prompt = false;
    }
}
