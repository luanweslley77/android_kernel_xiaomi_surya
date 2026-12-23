# SPDX-License-Identifier: GPL-2.0-only
srctree := $(abspath $(dir $(lastword $(MAKEFILE_LIST)))/../../..)

ifeq ($(V),1)
  Q =
  msg =
else
  Q = @
  msg = @printf '  %-8s %s%s\n' "$(1)" "$(notdir $(2))" "$(if $(3), $(3))";
  MAKEFLAGS += --no-print-directory
endif

# always use the host compiler
HOSTCC ?= gcc
HOSTCFLAGS ?=
HOSTLDFLAGS ?=
CC := $(HOSTCC)

OUTPUT ?= $(srctree)/tools/bpf/resolve_btfids/
BINARY := $(OUTPUT)/resolve_btfids
SRCDIR := $(srctree)/tools/bpf/resolve_btfids
SRCS := $(SRCDIR)/main.c $(SRCDIR)/btf_parse.c
HDRS := $(SRCDIR)/btf_parse.h

CFLAGS := -O2 -g -Wall -Wextra -D_FILE_OFFSET_BITS=64
CFLAGS += -I$(SRCDIR) $(HOSTCFLAGS) -std=gnu99
LDFLAGS := $(HOSTLDFLAGS)
LIBS ?= -lelf

all: $(BINARY)

$(OUTPUT):
	$(Q)mkdir -p $(OUTPUT)

.DELETE_ON_ERROR:

$(BINARY): $(SRCS) $(HDRS) $(SRCDIR)/Makefile | $(OUTPUT)
	$(call msg,CCLD,$@)
	$(Q)$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(SRCS) $(LIBS)

clean:
	$(Q)rm -f $(BINARY)
	$(Q)rmdir $(OUTPUT) 2>/dev/null || true

.PHONY: all clean
