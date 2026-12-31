# Makefile -- unmkpkg structure-aware AFL++ mutator + checksum/seed tooling
#
# Targets:
#   make                 build the AFL++ custom mutator shared library
#   make ck_tool         build the direct C-checksum harness
#   make seeds           (re)generate the deterministic seed/fixture packages
#   make mutator_cli     build the standalone mutator driver used by validate.py
#   make validate        run the target-validation script under QEMU
#   make clean           remove build products
#
# The mutator targets the AFL++ 4.21c custom-mutator C API (afl_custom_init /
# afl_custom_fuzz / afl_custom_deinit). Like the repo's existing layer3 mutator
# it is self-contained and needs no AFL++ headers to build; AFL_DIR is recorded
# for reference and header availability only.

CC      ?= gcc
AFL_DIR ?= $(HOME)/fuzzwork/AFLplusplus
CFLAGS  ?= -O3 -Wall -Wextra
SANFLAGS ?= -O1 -g -fsanitize=address,undefined -Wall -Wextra

all: unmkpkg_mutator.so

# AFL++ custom mutator shared library.
unmkpkg_mutator.so: unmkpkg_mutator.c
	$(CC) $(CFLAGS) -I$(AFL_DIR)/include -shared -fPIC -o $@ $<

# Direct C-checksum harness (includes the mutator TU to reach static funcs).
ck_tool: ck_tool.c unmkpkg_mutator.c
	$(CC) $(CFLAGS) -o $@ ck_tool.c

# Standalone driver: runs the real mutator to emit packages for validate.py.
mutator_cli: mutator_cli.c unmkpkg_mutator.c
	$(CC) $(CFLAGS) -o $@ mutator_cli.c unmkpkg_mutator.c

seeds: pkggen.py checksum.py
	python3 pkggen.py seeds

validate: unmkpkg_mutator.so mutator_cli
	python3 validate.py

clean:
	rm -f unmkpkg_mutator.so ck_tool mutator_cli
	rm -rf __pycache__

.PHONY: all seeds validate clean
