/**
 * terminal_parser.h - VT100/ANSI escape-sequence parser for command interception
 *
 * Processes the bidirectional byte stream between client and backend
 * to extract shell commands entered by the user. Handles:
 *   - Input line building (client->backend direction)
 *   - Editing keystrokes (backspace, arrows, delete, Ctrl+U, Ctrl+W)
 *   - Escape sequence parsing (CSI, OSC, DCS)
 *   - Prompt detection (backend->client direction)
 */
#ifndef TERMINAL_PARSER_H
#define TERMINAL_PARSER_H

#include "common.h"
#include <regex.h>

/* Maximum input line length to track */
#define TERM_INPUT_MAX      8192
#define TERM_ESC_PARAMS_MAX 64
#define TERM_LAST_LINE_MAX  1024

/* Forward declaration */
typedef struct terminal_parser terminal_parser_t;

/* Callback type: called when a complete command is detected */
typedef void (*terminal_command_cb)(terminal_parser_t *tp,
                                    const char *command, void *userdata);

/* ================================================================
 * Terminal parser structure
 * ================================================================ */

struct terminal_parser {
    /* ------ Input line builder (client -> backend) ------ */
    char   *input_line;            /* accumulated input buffer */
    int     input_len;             /* current length */
    int     input_cap;             /* allocated capacity */
    int     cursor_pos;            /* cursor position within input_line */

    /* ------ Escape sequence parser state ------ */
    tparser_state_t state;
    char    esc_params[TERM_ESC_PARAMS_MAX];  /* CSI/OSC parameter bytes */
    int     esc_param_len;
    char    esc_intermediate;      /* byte between ESC and final */
    bool    esc_private;           /* CSI starts with '?' */

    /* ------ Prompt detection (backend -> client) ------ */
    regex_t prompt_regex;          /* compiled from config */
    bool    prompt_compiled;
    char    prompt_pattern[256];   /* original regex pattern string */
    char    last_output_line[TERM_LAST_LINE_MAX];
    int     last_output_len;
    bool    at_prompt;             /* true when backend output matches prompt */

    /* ------ Alternate screen detection ------ */
    bool    in_alternate_screen;   /* true when ESC[?1049h was seen */

    /* ------ Callback ------ */
    terminal_command_cb on_command;
    void   *userdata;
};

/* ================================================================
 * Public API
 * ================================================================ */

/**
 * Create a new terminal parser.
 */
terminal_parser_t *terminal_parser_create(void);

/**
 * Destroy the terminal parser and free resources.
 */
void terminal_parser_destroy(terminal_parser_t *tp);

/**
 * Set the prompt detection regex pattern.
 * Returns 0 on success, -1 if the regex is invalid.
 */
int terminal_parser_set_prompt(terminal_parser_t *tp, const char *regex_pattern);

/**
 * Set the command callback.
 */
void terminal_parser_set_callback(terminal_parser_t *tp,
                                   terminal_command_cb cb, void *userdata);

/**
 * Process input data from client to backend.
 * Builds the input line and detects command submission on CR/LF.
 */
void terminal_parser_process_input(terminal_parser_t *tp,
                                    const uint8_t *data, int len);

/**
 * Process output data from backend to client.
 * Detects shell prompts to reset input state for next command.
 */
void terminal_parser_process_output(terminal_parser_t *tp,
                                     const uint8_t *data, int len);

/**
 * Reset the parser state (e.g., on new session or after signal).
 */
void terminal_parser_reset(terminal_parser_t *tp);

/**
 * Get the current accumulated input line (for debug/display).
 */
const char *terminal_parser_get_current_line(terminal_parser_t *tp);

#endif /* TERMINAL_PARSER_H */
