CC ?= cc
CFLAGS ?= -O2
override CFLAGS += -std=c11 -Wall -Wextra -Wpedantic -Werror
override CPPFLAGS += -Iwtp
PKG_CONFIG ?= pkg-config
TLS_CFLAGS = $(shell $(PKG_CONFIG) --cflags 'mbedtls >= 4.1' 'mbedtls < 4.2')
TLS_LIBS = $(shell $(PKG_CONFIG) --static --libs 'mbedtls >= 4.1' 'mbedtls < 4.2')
CORE = wtp/capwap.c wtp/session.c
HEADERS = wtp/capwap.h wtp/session.h

.PHONY: all test
all: build/capwap-wtp

build:
	mkdir -p $@

build/capwap-wtp: $(CORE) $(HEADERS) wtp/linux.c | build
	$(PKG_CONFIG) --exists 'mbedtls >= 4.1' 'mbedtls < 4.2'
	$(CC) $(CPPFLAGS) $(TLS_CFLAGS) $(CFLAGS) $(LDFLAGS) $(CORE) wtp/linux.c $(TLS_LIBS) $(LDLIBS) -o $@

build/test-capwap: $(CORE) $(HEADERS) tests/test_capwap.c | build
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) $(CORE) tests/test_capwap.c $(LDLIBS) -o $@

test: build/test-capwap
	./build/test-capwap
	PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -p 'test_*.py'

.PHONY: test-dtls
test-dtls: build/capwap-wtp
	python3 tests/dtls_loopback.py
