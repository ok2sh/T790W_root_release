# Build the two on-device helpers from source. The release ships prebuilt
# binaries in ../bin; this Makefile is for rebuilding them.
NDK ?= $(ANDROID_NDK_ROOT)
API ?= 30
HOST_TAG ?= $(shell uname -s | tr '[:upper:]' '[:lower:]')-$(shell uname -m)
CC := $(NDK)/toolchains/llvm/prebuilt/$(HOST_TAG)/bin/aarch64-linux-android$(API)-clang
CFLAGS := -O2 -std=gnu11 -Wall -Wextra -Werror -fPIE -pie

all: oracle chain

oracle:
	$(CC) $(CFLAGS) oracle/km_oracle_probe.c oracle/km_import_req.c oracle/km_oracle_cli.c -ldl -o ../bin/km_oracle

chain:
	$(CC) $(CFLAGS) chain/km_read_chain_sender.c chain/km_read_chain_req.c -ldl -o ../bin/km_chain

clean:
	rm -f ../bin/km_oracle ../bin/km_chain

.PHONY: all oracle chain clean
