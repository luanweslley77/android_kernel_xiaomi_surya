/* SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause) */
#ifndef __RESOLVE_BTFIDS_BTF_PARSE_H
#define __RESOLVE_BTFIDS_BTF_PARSE_H

#include <stdbool.h>
#include <stdint.h>

#define BTF_MAGIC	0xeB9F
#define BTF_VERSION	1

struct btf_header {
	uint16_t	magic;
	uint8_t		version;
	uint8_t		flags;
	uint32_t	hdr_len;

	/* All offsets are in bytes relative to the end of this header */
	uint32_t	type_off;
	uint32_t	type_len;
	uint32_t	str_off;
	uint32_t	str_len;
};

struct btf_type {
	uint32_t	name_off;
	uint32_t	info;
	union {
		uint32_t size;
		uint32_t type;
	};
};

#define BTF_INFO_KIND(info)	(((info) >> 24) & 0x1f)
#define BTF_INFO_VLEN(info)	((info) & 0xffff)
#define BTF_INFO_KFLAG(info)	((info) >> 31)

#define BTF_KIND_UNKN		0
#define BTF_KIND_INT		1
#define BTF_KIND_PTR		2
#define BTF_KIND_ARRAY		3
#define BTF_KIND_STRUCT		4
#define BTF_KIND_UNION		5
#define BTF_KIND_ENUM		6
#define BTF_KIND_FWD		7
#define BTF_KIND_TYPEDEF	8
#define BTF_KIND_VOLATILE	9
#define BTF_KIND_CONST		10
#define BTF_KIND_RESTRICT	11
#define BTF_KIND_FUNC		12
#define BTF_KIND_FUNC_PROTO	13
#define BTF_KIND_VAR		14
#define BTF_KIND_DATASEC	15
#define BTF_KIND_FLOAT		16
#define BTF_KIND_DECL_TAG	17
#define BTF_KIND_TYPE_TAG	18
#define BTF_KIND_ENUM64		19

struct btf_enum {
	uint32_t	name_off;
	int32_t		val;
};

struct btf_array {
	uint32_t	type;
	uint32_t	index_type;
	uint32_t	nelems;
};

struct btf_member {
	uint32_t	name_off;
	uint32_t	type;
	uint32_t	offset;
};

struct btf_param {
	uint32_t	name_off;
	uint32_t	type;
};

struct btf_var {
	uint32_t	linkage;
};

struct btf_var_secinfo {
	uint32_t	type;
	uint32_t	offset;
	uint32_t	size;
};

struct btf_decl_tag {
	int32_t		component_idx;
};

struct btf_enum64 {
	uint32_t	name_off;
	uint32_t	val_lo32;
	uint32_t	val_hi32;
};

struct btf;

struct btf *btf__parse(const char *path);
void btf__free(struct btf *btf);
uint32_t btf__get_nr_types(const struct btf *btf);
const struct btf_type *btf__type_by_id(const struct btf *btf, uint32_t id);
const char *btf__name_by_offset(const struct btf *btf, uint32_t off);

static inline uint32_t btf_kind(const struct btf_type *t)
{
	return BTF_INFO_KIND(t->info);
}

static inline bool btf_is_func(const struct btf_type *t)
{
	return btf_kind(t) == BTF_KIND_FUNC;
}

static inline bool btf_is_struct(const struct btf_type *t)
{
	return btf_kind(t) == BTF_KIND_STRUCT;
}

static inline bool btf_is_union(const struct btf_type *t)
{
	return btf_kind(t) == BTF_KIND_UNION;
}

static inline bool btf_is_typedef(const struct btf_type *t)
{
	return btf_kind(t) == BTF_KIND_TYPEDEF;
}

#endif /* __RESOLVE_BTFIDS_BTF_PARSE_H */
