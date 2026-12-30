CC      ?= gcc
OPT     ?= -O3 -march=native
CFLAGS  := -std=c11 -D_GNU_SOURCE $(OPT) -Wall -Wextra -Werror -Wshadow -Wpedantic -pthread
DEBUG_CFLAGS := -std=c11 -D_GNU_SOURCE -O1 -g -Wall -Wextra -Werror -Wshadow -Wpedantic -pthread -fsanitize=address,undefined -fno-omit-frame-pointer

PREFIX  ?= $(HOME)/.local
BINDIR  := $(DESTDIR)$(PREFIX)/bin

BUILD   := build
LIB_SRC := src/core.c src/json.c src/store.c src/compact.c src/http.c src/tools.c src/session.c src/ui.c src/agy.c src/image.c src/subagent.c
CLI_SRC := src/main.c
TST_SRC := tests/test_harn.c

LIB_HDR := src/core.h src/json.h src/store.h src/compact.h src/http.h src/tools.h src/session.h src/ui.h src/agy.h src/image.h src/subagent.h

.PHONY: all install uninstall test asan bench clean

all: $(BUILD)/zaiq

$(BUILD):
	@mkdir -p $(BUILD)

$(BUILD)/zaiq: $(LIB_SRC) $(CLI_SRC) $(LIB_HDR) | $(BUILD)
	$(CC) $(CFLAGS) -Isrc $(LIB_SRC) $(CLI_SRC) -o $@

$(BUILD)/test_harn: $(LIB_SRC) $(TST_SRC) $(LIB_HDR) | $(BUILD)
	$(CC) $(CFLAGS) -O2 -Isrc $(LIB_SRC) $(TST_SRC) -o $@

$(BUILD)/test_harn_asan: $(LIB_SRC) $(TST_SRC) $(LIB_HDR) | $(BUILD)
	$(CC) $(DEBUG_CFLAGS) -Isrc $(LIB_SRC) $(TST_SRC) -o $@

test: $(BUILD)/test_harn
	./$(BUILD)/test_harn

asan: $(BUILD)/test_harn_asan
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 ./$(BUILD)/test_harn_asan

bench: $(BUILD)/zaiq
	./$(BUILD)/zaiq bench --n 10000

install: $(BUILD)/zaiq
	install -Dm755 $(BUILD)/zaiq $(BINDIR)/zaiq

uninstall:
	rm -f $(BINDIR)/zaiq

clean:
	rm -rf $(BUILD)
