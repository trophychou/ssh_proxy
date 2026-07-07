# ================================================================
# SSH Proxy - Build System
# ================================================================
#
# Linux (Ubuntu/Debian):
#   sudo apt install libssh-dev libevent-dev libmicrohttpd-dev \
#       libjansson-dev libcurl4-openssl-dev libssl-dev
#   make all
#
# Windows (MSYS2/MinGW-w64):
#   pacman -S mingw-w64-x86_64-libssh mingw-w64-x86_64-libevent \
#       mingw-w64-x86_64-libmicrohttpd mingw-w64-x86_64-jansson \
#       mingw-w64-x86_64-curl mingw-w64-x86_64-openssl
#   make all
#
# Build:
#   make all          Build both binaries
#   make proxy        Build only the SSH proxy daemon
#   make web          Build only the web management server
#   make clean        Remove build artifacts
# ================================================================

# ---- Platform detection ----
UNAME_S := $(shell uname -s 2>/dev/null || echo Windows)
IS_WINDOWS := $(findstring Windows,$(UNAME_S))
IS_MSYS    := $(findstring MSYS,$(UNAME_S))
IS_MINGW   := $(findstring MINGW,$(UNAME_S))

# ---- MinGW prefix (auto-detect or override) ----
MINGW_PREFIX ?= /mingw64

# ---- Compiler settings ----
CC       ?= gcc
CFLAGS   := -std=c11 -Wall -Wextra \
            -Wno-unused-parameter -Wformat=2 \
            -O2 -g -D_GNU_SOURCE

# ---- Platform-specific flags ----
ifneq ($(or $(IS_WINDOWS),$(IS_MSYS),$(IS_MINGW)),)
  # Windows / MinGW / MSYS2
  CFLAGS  += -I$(MINGW_PREFIX)/include
  LDFLAGS := -L$(MINGW_PREFIX)/lib
  LDLIBS  := -lssh -levent_core -levent_extra -levent \
             -ljansson -lcurl -lmicrohttpd \
             -lssl -lcrypto -lpthread -lws2_32 -lcrypt32 -lgnurx
  CFLAGS  += -DUSE_LIBCURL -DUSE_LIBMICROHTTPD
  # Build .exe files on Windows
  PROXY_BIN := ssh_proxy_main.exe
  WEB_BIN   := ssh_proxy_web.exe
else
  # Linux
  CFLAGS  += -fstack-protector-strong -D_FORTIFY_SOURCE=2
  CFLAGS  += $(shell pkg-config --cflags libssh libevent jansson libcurl libmicrohttpd 2>/dev/null)
  LDFLAGS := -Wl,-z,relro -Wl,-z,now
  LDLIBS  := $(shell pkg-config --libs libssh libevent jansson libcurl libmicrohttpd 2>/dev/null)
  LDLIBS  += -lpthread -lrt -lcrypto -lssl
  CFLAGS  += -DUSE_LIBCURL -DUSE_LIBMICROHTTPD
  PROXY_BIN := ssh_proxy_main
  WEB_BIN   := ssh_proxy_web
endif

# ---- Directories ----
SRC_DIR  := src
INC_DIR  := include
OBJ_DIR  := build/obj
BIN_DIR  := bin

# Source files for SSH proxy daemon
PROXY_SRCS := main.c config.c ssh_proxy.c ssh_session.c ssh_channel.c \
              auth.c terminal_parser.c filter_engine.c ipc.c rpc_client.c \
              thread_pool.c buffer.c logger.c

# Source files for web management server
WEB_SRCS   := main.c config.c web_server.c ipc.c rpc_client.c \
              buffer.c logger.c

# Object file paths
PROXY_OBJS := $(addprefix $(OBJ_DIR)/proxy/, $(PROXY_SRCS:.c=.o))
WEB_OBJS   := $(addprefix $(OBJ_DIR)/web/,   $(WEB_SRCS:.c=.o))

# Dependency files
DEPS := $(PROXY_OBJS:.o=.d) $(WEB_OBJS:.o=.d)

# ================================================================
# Targets
# ================================================================

.PHONY: all proxy web clean install test help

all: $(BIN_DIR)/$(PROXY_BIN) $(BIN_DIR)/$(WEB_BIN)

proxy: $(BIN_DIR)/$(PROXY_BIN)

web: $(BIN_DIR)/$(WEB_BIN)

# --- SSH Proxy Daemon ---
$(BIN_DIR)/$(PROXY_BIN): $(PROXY_OBJS) | $(BIN_DIR)
	@echo "  LD    $@"
	$(CC) $(LDFLAGS) $^ $(LDLIBS) -o $@

# --- Web Management Server ---
$(BIN_DIR)/$(WEB_BIN): $(WEB_OBJS) | $(BIN_DIR)
	@echo "  LD    $@"
	$(CC) $(LDFLAGS) $^ $(LDLIBS) -o $@

# --- Compilation rules ---
$(OBJ_DIR)/proxy/%.o: $(SRC_DIR)/%.c | $(OBJ_DIR)/proxy
	@echo "  CC    $<"
	$(CC) $(CFLAGS) -I$(INC_DIR) -DPROCESS_PROXY -MMD -MP -c $< -o $@

$(OBJ_DIR)/web/%.o: $(SRC_DIR)/%.c | $(OBJ_DIR)/web
	@echo "  CC    $<"
	$(CC) $(CFLAGS) -I$(INC_DIR) -DPROCESS_WEB -MMD -MP -c $< -o $@

# --- Directory scaffolding ---
$(BIN_DIR):
	@mkdir -p $@

$(OBJ_DIR)/proxy:
	@mkdir -p $@

$(OBJ_DIR)/web:
	@mkdir -p $@

# --- Include dependency files ---
-include $(DEPS)

# --- Install as application ---
install-app:
	@chmod +x scripts/install.sh scripts/ssh-proxy-ctl.sh
	@sudo bash scripts/install.sh
	@echo ""
	@echo "Run 'bash scripts/ssh-proxy-ctl.sh start' to launch"

# --- Clean ---
clean:
	@echo "Cleaning..."
	@rm -rf $(OBJ_DIR) $(BIN_DIR)

# --- Tests ---
test:
	@echo "No tests configured yet. Run: make -C tests"

# --- Help ---
help:
	@echo "SSH Proxy Build System"
	@echo "======================"
	@echo "Targets:"
	@echo "  all          Build both binaries"
	@echo "  proxy        Build SSH proxy daemon only"
	@echo "  web          Build web management server only"
	@echo "  clean        Remove build artifacts"
	@echo "  help         Show this message"
	@echo ""
	@echo "Usage after build:"
	@echo "  ./bin/ssh_proxy_main -c ./config/ssh_proxy.conf"
	@echo "  ./bin/ssh_proxy_web  -c ./config/ssh_proxy.conf"
