// SPDX-License-Identifier: GPL-2.0-only

#include <linux/module.h>

#define CREATE_TRACE_POINTS
#include <trace/events/android_vendor_lmk.h>

EXPORT_TRACEPOINT_SYMBOL_GPL(android_trigger_vendor_lmk_kill);
