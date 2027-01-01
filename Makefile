UNAME_S := $(shell uname -s)

ifeq ($(UNAME_S),Darwin)
  CC       ?= cc
  OPT      ?= -O3
  OS_DEFS  := -D_DARWIN_C_SOURCE
  STRIP_CMD := strip -x
  ASAN_ENV := ASAN_OPTIONS=halt_on_error=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1
else
  CC       ?= gcc
  OPT      ?= -O3 -march=native
  OS_DEFS  := -D_GNU_SOURCE
  STRIP_CMD := strip
  ASAN_ENV := ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1
endif

CFLAGS       := -std=c11 $(OS_DEFS) $(OPT) -Wall -Wextra -Werror -Wshadow -Wpedantic -pthread
DEBUG_CFLAGS := -std=c11 $(OS_DEFS) -O1 -g -Wall -Wextra -Werror -Wshadow -Wpedantic -pthread -fsanitize=address,undefined -fno-omit-frame-pointer
TSAN_CFLAGS  := -std=c11 $(OS_DEFS) -O1 -g -Wall -Wextra -Werror -Wshadow -Wpedantic -pthread -fsanitize=thread -fno-omit-frame-pointer
TSAN_ENV     := TSAN_OPTIONS=halt_on_error=1:second_deadlock_stack=1

PREFIX  ?= $(HOME)/.local
BINDIR  := $(DESTDIR)$(PREFIX)/bin

BUILD   := build
LIB_SRC := src/core.c src/json.c src/store.c src/compact.c src/http.c src/tools.c src/session.c src/ui.c src/agy.c src/codex.c src/image.c src/subagent.c src/ext.c src/mcp.c src/web.c src/browser.c src/migrate.c src/odd.c src/cron.c src/codegraph.c src/docs.c src/projects.c src/rlm.c src/refine.c src/desktop.c
CLI_SRC := src/main.c
TST_SRC := tests/test_harn.c
STR_SRC := tests/stress_enterprise.c
S5Y_SRC := tests/stress_5year.c

LIB_HDR := src/core.h src/json.h src/store.h src/compact.h src/http.h src/tools.h src/session.h src/ui.h src/agy.h src/codex.h src/image.h src/subagent.h src/ext.h src/mcp.h src/web.h src/browser.h src/migrate.h src/odd.h src/cron.h src/codegraph.h src/docs.h src/projects.h src/rlm.h src/refine.h src/desktop.h src/desktop_assets.h

.PHONY: all desktop-window assets install uninstall test asan stress stress-asan stress-tsan stress-5yr stress-50yr bench clean

all: $(BUILD)/zaiq

$(BUILD):
	@mkdir -p $(BUILD)

$(BUILD)/zaiq: $(LIB_SRC) $(CLI_SRC) $(LIB_HDR) | $(BUILD)
	$(CC) $(CFLAGS) -Isrc $(LIB_SRC) $(CLI_SRC) -o $@

# Native ~35 KB Linux GTK3/WebKitGTK dlopen shell (always dynamically linked, zero -dev headers needed)
WIN_CC ?= cc
$(BUILD)/zaiq-window: packaging/linux/zaiq_window_linux.c | $(BUILD)
	$(WIN_CC) -std=c11 -O2 -Wall -Wextra -Werror -Wshadow -Wpedantic packaging/linux/zaiq_window_linux.c -ldl -o $@

desktop-window:
ifeq ($(UNAME_S),Linux)
	$(MAKE) $(BUILD)/zaiq-window
endif

assets:
	python3 scripts/gen_desktop_assets.py

$(BUILD)/test_harn: $(LIB_SRC) $(TST_SRC) $(LIB_HDR) | $(BUILD)
	$(CC) $(CFLAGS) -O2 -Isrc $(LIB_SRC) $(TST_SRC) -o $@

$(BUILD)/test_harn_asan: $(LIB_SRC) $(TST_SRC) $(LIB_HDR) | $(BUILD)
	$(CC) $(DEBUG_CFLAGS) -Isrc $(LIB_SRC) $(TST_SRC) -o $@

$(BUILD)/stress_enterprise: $(LIB_SRC) $(STR_SRC) $(LIB_HDR) | $(BUILD)
	$(CC) $(CFLAGS) -Isrc $(LIB_SRC) $(STR_SRC) -o $@

$(BUILD)/stress_enterprise_asan: $(LIB_SRC) $(STR_SRC) $(LIB_HDR) | $(BUILD)
	$(CC) $(DEBUG_CFLAGS) -Isrc $(LIB_SRC) $(STR_SRC) -o $@

$(BUILD)/stress_enterprise_tsan: $(LIB_SRC) $(STR_SRC) $(LIB_HDR) | $(BUILD)
	$(CC) $(TSAN_CFLAGS) -Isrc $(LIB_SRC) $(STR_SRC) -o $@

$(BUILD)/stress_5year: $(LIB_SRC) $(S5Y_SRC) $(LIB_HDR) | $(BUILD)
	$(CC) $(CFLAGS) -Isrc $(LIB_SRC) $(S5Y_SRC) -o $@ -lm

$(BUILD)/stress_5year_asan: $(LIB_SRC) $(S5Y_SRC) $(LIB_HDR) | $(BUILD)
	$(CC) $(DEBUG_CFLAGS) -Isrc $(LIB_SRC) $(S5Y_SRC) -o $@ -lm

test: $(BUILD)/test_harn
	./$(BUILD)/test_harn

asan: $(BUILD)/test_harn_asan
	$(ASAN_ENV) ./$(BUILD)/test_harn_asan

stress: $(BUILD)/stress_enterprise
	./$(BUILD)/stress_enterprise

stress-asan: $(BUILD)/stress_enterprise_asan
	$(ASAN_ENV) ./$(BUILD)/stress_enterprise_asan --quick

stress-tsan: $(BUILD)/stress_enterprise_tsan
	$(TSAN_ENV) ./$(BUILD)/stress_enterprise_tsan --quick

stress-5yr: $(BUILD)/stress_5year
	./$(BUILD)/stress_5year

stress-50yr: $(BUILD)/stress_5year
	./$(BUILD)/stress_5year --years=50

bench: $(BUILD)/zaiq
	./$(BUILD)/zaiq bench --n 10000

install: $(BUILD)/zaiq
	mkdir -p $(BINDIR)
	install -m 755 $(BUILD)/zaiq $(BINDIR)/zaiq
	-$(STRIP_CMD) $(BINDIR)/zaiq 2>/dev/null || true
	@if [ -f "$(BUILD)/zaiq-window" ]; then \
		install -m 755 $(BUILD)/zaiq-window $(BINDIR)/zaiq-window; \
		$(STRIP_CMD) $(BINDIR)/zaiq-window 2>/dev/null || true; \
	fi

uninstall:
	rm -f $(BINDIR)/zaiq $(BINDIR)/zaiq-window

clean:
	rm -rf $(BUILD)
