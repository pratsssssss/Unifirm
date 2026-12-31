# NTFS mutator build (run.sh builds the same library per run); outputs remain outside Git.
CAMPAIGN_ROOT ?= $(HOME)/fuzzwork/campaigns/usb-final
BUILD_DIR ?= $(CAMPAIGN_ROOT)/build
SEEDS_DIR ?= $(HOME)/fuzzwork/campaigns/usb-u1/seeds/run1
CC ?= gcc
CFLAGS ?= -O2 -Wall -Wextra -Wpedantic -Werror
SANFLAGS ?= -O1 -g -Wall -Wextra -Wpedantic -Werror -fsanitize=address,undefined -fno-omit-frame-pointer
.PHONY: all mutator
all: mutator
$(BUILD_DIR):
	mkdir -p "$@"
mutator: $(BUILD_DIR)
	$(CC) $(CFLAGS) -std=c11 -fPIC -shared -o "$(BUILD_DIR)/ntfs_mutator.so" ntfs_mutator.c
