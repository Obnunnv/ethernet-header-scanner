CC ?= cc
CFLAGS ?= -O2 -g
ETHSCAN_CFLAGS := -std=c11 -Wall -Wextra -Wpedantic -Wshadow \
	-Wformat=2 -Wstrict-prototypes -Wmissing-prototypes
LDFLAGS ?=

BIN := ethscan
SRC := ethscan.c

.PHONY: all test clean

all: $(BIN)

$(BIN): $(SRC)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(ETHSCAN_CFLAGS) -o $@ $< $(LDFLAGS)

test: $(BIN)
	python3 tests/run_tests.py

clean:
	rm -f $(BIN)
