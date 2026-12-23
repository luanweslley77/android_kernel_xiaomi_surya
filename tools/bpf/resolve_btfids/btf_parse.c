// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
/*
 * Minimal BTF reader used by resolve_btfids.
 *
 * The kernel tree's tools/lib/bpf predates BTF support, so resolve_btfids
 * carries the small subset of BTF parsing it needs instead of pulling in a
 * full libbpf backport.
 */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <gelf.h>
#include <libelf.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "btf_parse.h"

struct btf {
	unsigned char		*raw_data;
	size_t			raw_size;
	const struct btf_header	*hdr;
	const unsigned char	*types_data;
	uint32_t		type_len;
	const char		*strs_data;
	uint32_t		str_len;
	uint32_t		nr_types;
	uint32_t		*type_offs;
};

static int read_file(const char *path, unsigned char **bufp, size_t *sizep)
{
	struct stat st;
	unsigned char *buf, *newbuf;
	size_t cap, done = 0;
	ssize_t n;
	int fd;

	fd = open(path, O_RDONLY);
	if (fd < 0) {
		fprintf(stderr, "FAILED cannot open %s: %s\n",
			path, strerror(errno));
		return -1;
	}

	if (fstat(fd, &st)) {
		fprintf(stderr, "FAILED cannot stat %s: %s\n",
			path, strerror(errno));
		close(fd);
		return -1;
	}

	cap = st.st_size > 0 ? (size_t)st.st_size + 1 : 4096;
	buf = malloc(cap);
	if (!buf) {
		close(fd);
		return -1;
	}

	for (;;) {
		if (done == cap) {
			cap *= 2;
			newbuf = realloc(buf, cap);
			if (!newbuf) {
				free(buf);
				close(fd);
				return -1;
			}
			buf = newbuf;
		}
		n = read(fd, buf + done, cap - done);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			fprintf(stderr, "FAILED cannot read %s: %s\n",
				path, strerror(errno));
			free(buf);
			close(fd);
			return -1;
		}
		if (n == 0)
			break;
		done += n;
	}

	close(fd);
	*bufp = buf;
	*sizep = done;
	return 0;
}

static bool is_raw_btf(const char *path)
{
	unsigned char magic[2];
	ssize_t n;
	int fd;

	fd = open(path, O_RDONLY);
	if (fd < 0)
		return false;
	n = read(fd, magic, sizeof(magic));
	close(fd);

	return n == sizeof(magic) && magic[0] == 0x9f && magic[1] == 0xeb;
}

static int read_elf_btf(const char *path, unsigned char **bufp, size_t *sizep)
{
	Elf_Scn *scn = NULL;
	size_t shdrstrndx;
	unsigned char *buf = NULL;
	Elf *elf;
	int fd;

	fd = open(path, O_RDONLY);
	if (fd < 0) {
		fprintf(stderr, "FAILED cannot open %s: %s\n",
			path, strerror(errno));
		return -1;
	}

	elf_version(EV_CURRENT);
	elf = elf_begin(fd, ELF_C_READ, NULL);
	if (!elf) {
		fprintf(stderr, "FAILED cannot create ELF descriptor for %s: %s\n",
			path, elf_errmsg(-1));
		close(fd);
		return -1;
	}

	if (elf_getshdrstrndx(elf, &shdrstrndx) != 0) {
		fprintf(stderr, "FAILED cannot get shdr str ndx for %s\n", path);
		goto err;
	}

	while ((scn = elf_nextscn(elf, scn)) != NULL) {
		Elf_Data *data;
		GElf_Shdr sh;
		const char *name;

		if (gelf_getshdr(scn, &sh) != &sh) {
			fprintf(stderr, "FAILED get section header for %s\n", path);
			goto err;
		}

		name = elf_strptr(elf, shdrstrndx, sh.sh_name);
		if (!name) {
			fprintf(stderr, "FAILED get section name for %s\n", path);
			goto err;
		}

		if (strcmp(name, ".BTF"))
			continue;

		if (sh.sh_type == SHT_NOBITS)
			continue;

		data = elf_getdata(scn, 0);
		if (!data || !data->d_buf || !data->d_size) {
			fprintf(stderr, "FAILED to get .BTF data from %s\n", path);
			goto err;
		}

		buf = malloc(data->d_size);
		if (!buf)
			goto err;

		memcpy(buf, data->d_buf, data->d_size);
		*bufp = buf;
		*sizep = data->d_size;
		elf_end(elf);
		close(fd);
		return 0;
	}

	fprintf(stderr, "FAILED to find .BTF section in %s\n", path);
err:
	free(buf);
	elf_end(elf);
	close(fd);
	return -1;
}

static int btf_type_size(const struct btf_type *t)
{
	const int base_size = sizeof(struct btf_type);
	uint16_t vlen = BTF_INFO_VLEN(t->info);

	switch (btf_kind(t)) {
	case BTF_KIND_FWD:
	case BTF_KIND_CONST:
	case BTF_KIND_VOLATILE:
	case BTF_KIND_RESTRICT:
	case BTF_KIND_PTR:
	case BTF_KIND_TYPEDEF:
	case BTF_KIND_FUNC:
	case BTF_KIND_FLOAT:
	case BTF_KIND_TYPE_TAG:
		return base_size;
	case BTF_KIND_INT:
		return base_size + sizeof(uint32_t);
	case BTF_KIND_ENUM:
		return base_size + vlen * sizeof(struct btf_enum);
	case BTF_KIND_ENUM64:
		return base_size + vlen * sizeof(struct btf_enum64);
	case BTF_KIND_ARRAY:
		return base_size + sizeof(struct btf_array);
	case BTF_KIND_STRUCT:
	case BTF_KIND_UNION:
		return base_size + vlen * sizeof(struct btf_member);
	case BTF_KIND_FUNC_PROTO:
		return base_size + vlen * sizeof(struct btf_param);
	case BTF_KIND_VAR:
		return base_size + sizeof(struct btf_var);
	case BTF_KIND_DATASEC:
		return base_size + vlen * sizeof(struct btf_var_secinfo);
	case BTF_KIND_DECL_TAG:
		return base_size + sizeof(struct btf_decl_tag);
	default:
		fprintf(stderr, "FAILED unsupported BTF kind %u\n", btf_kind(t));
		return -EINVAL;
	}
}

static struct btf *btf__new(unsigned char *raw_data, size_t raw_size)
{
	const struct btf_header *hdr;
	struct btf *btf = NULL;
	const unsigned char *types;
	uint32_t cap = 1024;
	uint64_t pos = 0;
	uint32_t nr = 0;

	if (raw_size < sizeof(*hdr))
		goto err;

	hdr = (const struct btf_header *)raw_data;
	if (hdr->magic != BTF_MAGIC || hdr->version != BTF_VERSION ||
	    hdr->hdr_len < sizeof(*hdr)) {
		fprintf(stderr, "FAILED malformed BTF header\n");
		goto err;
	}

	if ((uint64_t)hdr->hdr_len + hdr->type_off + hdr->type_len > raw_size ||
	    (uint64_t)hdr->hdr_len + hdr->str_off + hdr->str_len > raw_size) {
		fprintf(stderr, "FAILED BTF sections out of bounds\n");
		goto err;
	}

	if (!hdr->str_len ||
	    raw_data[(uint64_t)hdr->hdr_len + hdr->str_off +
		     hdr->str_len - 1] != '\0') {
		fprintf(stderr, "FAILED BTF string section is not terminated\n");
		goto err;
	}

	btf = calloc(1, sizeof(*btf));
	if (!btf)
		goto err;

	btf->raw_data = raw_data;
	btf->raw_size = raw_size;
	btf->hdr = hdr;
	types = raw_data + hdr->hdr_len + hdr->type_off;
	btf->types_data = types;
	btf->type_len = hdr->type_len;
	btf->strs_data = (const char *)raw_data + hdr->hdr_len + hdr->str_off;
	btf->str_len = hdr->str_len;

	btf->type_offs = malloc(cap * sizeof(*btf->type_offs));
	if (!btf->type_offs)
		goto err;

	while (pos < btf->type_len) {
		const struct btf_type *t;
		int size;

		if (pos + sizeof(*t) > btf->type_len) {
			fprintf(stderr, "FAILED malformed BTF type section\n");
			goto err;
		}

		t = (const struct btf_type *)(types + pos);
		size = btf_type_size(t);
		if (size < 0 || pos + size > btf->type_len) {
			fprintf(stderr, "FAILED malformed BTF type %u\n", nr + 1);
			goto err;
		}

		if (nr == cap) {
			uint32_t *tmp;

			cap *= 2;
			tmp = realloc(btf->type_offs, cap * sizeof(*tmp));
			if (!tmp)
				goto err;
			btf->type_offs = tmp;
		}

		btf->type_offs[nr++] = pos;
		pos += size;
	}

	btf->nr_types = nr;
	return btf;
err:
	if (btf) {
		free(btf->type_offs);
		free(btf);
	}
	return NULL;
}

struct btf *btf__parse(const char *path)
{
	unsigned char *raw = NULL;
	unsigned char *btf_buf = NULL;
	size_t raw_size = 0, btf_size = 0;
	struct btf *btf;

	if (is_raw_btf(path)) {
		if (read_file(path, &raw, &raw_size))
			return NULL;
		btf_buf = raw;
		btf_size = raw_size;
	} else if (read_elf_btf(path, &btf_buf, &btf_size)) {
		return NULL;
	}

	btf = btf__new(btf_buf, btf_size);
	if (!btf)
		free(btf_buf);
	return btf;
}

void btf__free(struct btf *btf)
{
	if (!btf)
		return;
	free(btf->type_offs);
	free(btf->raw_data);
	free(btf);
}

uint32_t btf__get_nr_types(const struct btf *btf)
{
	return btf->nr_types;
}

const struct btf_type *btf__type_by_id(const struct btf *btf, uint32_t id)
{
	if (!id || id > btf->nr_types)
		return NULL;
	return (const struct btf_type *)(btf->types_data +
					 btf->type_offs[id - 1]);
}

const char *btf__name_by_offset(const struct btf *btf, uint32_t off)
{
	if (off >= btf->str_len)
		return NULL;
	return btf->strs_data + off;
}
