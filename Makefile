CC ?= gcc
CFLAGS ?= -std=c11 -D_GNU_SOURCE -Wall -Wextra -Werror -O2 -Iinclude
SAN_FLAGS = -fsanitize=address,undefined -g -O0

SRCS = src/main.c src/ns.c src/cgroup.c src/seccomp.c
HDRS = include/agentbox.h

.PHONY: all build test test-asan bench clean

all: build/agentbox

build:
	mkdir -p build

build/agentbox: $(SRCS) $(HDRS) | build
	$(CC) $(CFLAGS) $(SRCS) -o $@

build/agentbox_asan: $(SRCS) $(HDRS) | build
	$(CC) -std=c11 -D_GNU_SOURCE -Wall -Wextra -Werror $(SAN_FLAGS) -Iinclude $(SRCS) -o $@

test: build/agentbox
	bash tests/test_agentbox.sh ./build/agentbox

test-asan: build/agentbox_asan
	bash tests/test_agentbox.sh ./build/agentbox_asan

bench: build/agentbox
	bash bench/bench_startup.sh ./build/agentbox

clean:
	rm -rf build
