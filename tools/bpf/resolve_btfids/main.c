// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)

/*
 * resolve_btfids scans Elf object for .BTF_ids section and resolves
 * its symbols with BTF ID values.
 *
 * Each symbol points to 4 bytes data and is expected to have
 * following name syntax:
 *
 * __BTF_ID__<type>__<symbol>[__<id>]
 *
 * type is:
 *
 *   func    - lookup BTF_KIND_FUNC symbol with <symbol> name
 *             and store its ID into the data:
 *
 *             __BTF_ID__func__vfs_close__1:
 *             .zero 4
 *
 *   struct  - lookup BTF_KIND_STRUCT symbol with <symbol> name
 *             and store its ID into the data:
 *
 *             __BTF_ID__struct__sk_buff__1:
 *             .zero 4
 *
 *   union   - lookup BTF_KIND_UNION symbol with <symbol> name
 *             and store its ID into the data:
 *
 *             __BTF_ID__union__thread_union__1:
 *             .zero 4
 *
 *   typedef - lookup BTF_KIND_TYPEDEF symbol with <symbol> name
 *             and store its ID into the data:
 *
 *             __BTF_ID__typedef__pid_t__1:
 *             .zero 4
 *
 *   set     - store symbol size into first 4 bytes and sort following
 *             ID list
 *
 *             __BTF_ID__set__list:
 *             .zero 4
 *             list:
 *             __BTF_ID__func__vfs_getattr__3:
 *             .zero 4
 *             __BTF_ID__func__vfs_fallocate__4:
 *             .zero 4
 */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <gelf.h>
#include <libelf.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "btf_parse.h"

#define BTF_IDS_SECTION	".BTF_ids"
#define BTF_ID		"__BTF_ID__"

#define BTF_STRUCT	"struct"
#define BTF_UNION	"union"
#define BTF_TYPEDEF	"typedef"
#define BTF_FUNC	"func"
#define BTF_SET		"set"

#define ADDR_CNT	100

struct btf_id {
	struct btf_id	*next;
	char		*name;
	union {
		int	 id;
		int	 cnt;
	};
	bool		 is_set;
	int		 addr_cnt;
	Elf64_Addr	 addr[ADDR_CNT];
};

struct object {
	const char *path;
	const char *btf;

	struct {
		int		 fd;
		Elf		*elf;
		Elf_Data	*symbols;
		Elf_Data	*idlist;
		int		 symbols_shndx;
		int		 idlist_shndx;
		size_t		 strtabidx;
		unsigned long	 idlist_addr;
	} efile;

	struct btf_id	*sets;
	struct btf_id	*structs;
	struct btf_id	*unions;
	struct btf_id	*typedefs;
	struct btf_id	*funcs;
};

static int verbose;

static int eprintf(int level, int var, const char *fmt, ...)
{
	va_list args;
	int ret = 0;

	if (var >= level) {
		va_start(args, fmt);
		ret = vfprintf(stderr, fmt, args);
		va_end(args);
	}
	return ret;
}

#ifndef pr_fmt
#define pr_fmt(fmt) fmt
#endif

#define pr_debug(fmt, ...) \
	eprintf(1, verbose, pr_fmt(fmt), ##__VA_ARGS__)
#define pr_debugN(n, fmt, ...) \
	eprintf(n, verbose, pr_fmt(fmt), ##__VA_ARGS__)
#define pr_debug2(fmt, ...) pr_debugN(2, pr_fmt(fmt), ##__VA_ARGS__)
#define pr_err(fmt, ...) \
	eprintf(0, verbose, pr_fmt(fmt), ##__VA_ARGS__)

static bool is_btf_id(const char *name)
{
	return name && !strncmp(name, BTF_ID, sizeof(BTF_ID) - 1);
}

static struct btf_id *btf_id__find(struct btf_id *head, const char *name)
{
	struct btf_id *id;

	for (id = head; id; id = id->next) {
		if (!strcmp(id->name, name))
			return id;
	}
	return NULL;
}

static struct btf_id *btf_id__add(struct btf_id **head, char *name, bool unique)
{
	struct btf_id *id;

	id = btf_id__find(*head, name);
	if (id)
		return unique ? NULL : id;

	id = calloc(1, sizeof(*id));
	if (id) {
		pr_debug("adding symbol %s\n", name);
		id->name = name;
		id->next = *head;
		*head = id;
	}
	return id;
}

static char *get_id(const char *prefix_end)
{
	/*
	 * __BTF_ID__func__vfs_truncate__0
	 * prefix_end =  ^
	 * pos        =    ^
	 */
	int len = strlen(prefix_end);
	int pos = sizeof("__") - 1;
	char *p, *id;

	if (pos >= len)
		return NULL;

	id = strdup(prefix_end + pos);
	if (!id)
		return NULL;

	/*
	 * __BTF_ID__func__vfs_truncate__0
	 * id =            ^
	 *
	 * cut the unique id part
	 */
	p = strrchr(id, '_');
	if (!p || p == id) {
		free(id);
		return NULL;
	}
	p--;
	if (*p != '_') {
		free(id);
		return NULL;
	}
	*p = '\0';
	return id;
}

static struct btf_id *add_set(struct object *obj, char *name)
{
	/*
	 * __BTF_ID__set__name
	 * name =    ^
	 * id   =         ^
	 */
	char *id = name + sizeof(BTF_SET "__") - 1;
	struct btf_id *set;
	int len = strlen(name);

	if (id >= name + len) {
		pr_err("FAILED to parse set name: %s\n", name);
		return NULL;
	}

	set = btf_id__add(&obj->sets, id, true);
	if (!set) {
		pr_err("FAILED duplicate or out-of-memory set name: %s\n", id);
		return NULL;
	}

	set->is_set = true;
	return set;
}

static struct btf_id *add_symbol(struct btf_id **head, char *name, size_t size)
{
	struct btf_id *entry;
	char *id;

	id = get_id(name + size);
	if (!id) {
		pr_err("FAILED to parse symbol name: %s\n", name);
		return NULL;
	}

	entry = btf_id__add(head, id, false);
	if (!entry || entry->name != id)
		free(id);
	return entry;
}

/*
 * The data of compressed section should be aligned to 4
 * (for 32bit) or 8 (for 64 bit) bytes. The binutils ld
 * sets sh_addralign to 1, which makes libelf fail with
 * misaligned section error during the update:
 *    FAILED elf_update(WRITE): invalid section alignment
 *
 * While waiting for ld fix, we fix the compressed sections
 * sh_addralign value manualy.
 */
static int compressed_section_fix(Elf *elf, Elf_Scn *scn, GElf_Shdr *sh)
{
	int expected = gelf_getclass(elf) == ELFCLASS32 ? 4 : 8;

	if (!(sh->sh_flags & SHF_COMPRESSED))
		return 0;

	if ((int)sh->sh_addralign == expected)
		return 0;

	pr_debug2(" - fixing wrong alignment sh_addralign %u, expected %u\n",
		  (unsigned int)sh->sh_addralign, expected);

	sh->sh_addralign = expected;

	if (gelf_update_shdr(scn, sh) == 0) {
		pr_err("FAILED cannot update section header: %s\n",
		       elf_errmsg(-1));
		return -1;
	}
	return 0;
}

static int elf_collect(struct object *obj)
{
	Elf_Scn *scn = NULL;
	size_t shdrstrndx;
	int idx = 0;
	Elf *elf;
	int fd;

	fd = open(obj->path, O_RDWR, 0666);
	if (fd == -1) {
		pr_err("FAILED cannot open %s: %s\n",
			obj->path, strerror(errno));
		return -1;
	}

	elf_version(EV_CURRENT);

	elf = elf_begin(fd, ELF_C_RDWR_MMAP, NULL);
	if (!elf) {
		pr_err("FAILED cannot create ELF descriptor: %s\n",
			elf_errmsg(-1));
		close(fd);
		return -1;
	}

	obj->efile.fd  = fd;
	obj->efile.elf = elf;

	elf_flagelf(elf, ELF_C_SET, ELF_F_LAYOUT);

	if (elf_getshdrstrndx(elf, &shdrstrndx) != 0) {
		pr_err("FAILED cannot get shdr str ndx\n");
		return -1;
	}

	/*
	 * Scan all the elf sections and look for save data
	 * from .BTF_ids section and symbols.
	 */
	while ((scn = elf_nextscn(elf, scn)) != NULL) {
		Elf_Data *data;
		GElf_Shdr sh;
		char *name;

		idx++;
		if (gelf_getshdr(scn, &sh) != &sh) {
			pr_err("FAILED get section(%d) header\n", idx);
			return -1;
		}

		name = elf_strptr(elf, shdrstrndx, sh.sh_name);
		if (!name) {
			pr_err("FAILED get section(%d) name\n", idx);
			return -1;
		}

		data = elf_getdata(scn, 0);
		if (!data) {
			pr_err("FAILED to get section(%d) data from %s\n",
				idx, name);
			return -1;
		}

		pr_debug2("section(%d) %s, size %ld, link %d, flags %lx, type=%d\n",
			  idx, name, (unsigned long) data->d_size,
			  (int) sh.sh_link, (unsigned long) sh.sh_flags,
			  (int) sh.sh_type);

		if (sh.sh_type == SHT_SYMTAB) {
			obj->efile.symbols       = data;
			obj->efile.symbols_shndx = idx;
			obj->efile.strtabidx     = sh.sh_link;
		} else if (!strcmp(name, BTF_IDS_SECTION)) {
			obj->efile.idlist       = data;
			obj->efile.idlist_shndx = idx;
			obj->efile.idlist_addr  = sh.sh_addr;
		}

		if (compressed_section_fix(elf, scn, &sh))
			return -1;
	}

	return 0;
}

static int symbols_collect(struct object *obj)
{
	Elf_Scn *scn = NULL;
	int n, i;
	GElf_Shdr sh;

	scn = elf_getscn(obj->efile.elf, obj->efile.symbols_shndx);
	if (!scn)
		return -1;

	if (gelf_getshdr(scn, &sh) != &sh)
		return -1;

	if (!sh.sh_entsize) {
		pr_err("FAILED invalid symtab entsize\n");
		return -1;
	}

	n = sh.sh_size / sh.sh_entsize;

	/*
	 * Scan symbols and look for the ones starting with
	 * __BTF_ID__* over .BTF_ids section.
	 */
	for (i = 0; i < n; i++) {
		char *prefix;
		struct btf_id *id;
		GElf_Sym sym;
		char *name;

		if (!gelf_getsym(obj->efile.symbols, i, &sym))
			return -1;

		if (sym.st_shndx != obj->efile.idlist_shndx)
			continue;

		name = elf_strptr(obj->efile.elf, obj->efile.strtabidx,
				  sym.st_name);

		if (!is_btf_id(name))
			continue;

		/*
		 * __BTF_ID__TYPE__vfs_truncate__0
		 * prefix =  ^
		 */
		prefix = name + sizeof(BTF_ID) - 1;

		/* struct */
		if (!strncmp(prefix, BTF_STRUCT, sizeof(BTF_STRUCT) - 1)) {
			id = add_symbol(&obj->structs, prefix,
					sizeof(BTF_STRUCT) - 1);
		/* union  */
		} else if (!strncmp(prefix, BTF_UNION, sizeof(BTF_UNION) - 1)) {
			id = add_symbol(&obj->unions, prefix,
					sizeof(BTF_UNION) - 1);
		/* typedef */
		} else if (!strncmp(prefix, BTF_TYPEDEF, sizeof(BTF_TYPEDEF) - 1)) {
			id = add_symbol(&obj->typedefs, prefix,
					sizeof(BTF_TYPEDEF) - 1);
		/* func */
		} else if (!strncmp(prefix, BTF_FUNC, sizeof(BTF_FUNC) - 1)) {
			id = add_symbol(&obj->funcs, prefix,
					sizeof(BTF_FUNC) - 1);
		/* set */
		} else if (!strncmp(prefix, BTF_SET, sizeof(BTF_SET) - 1)) {
			id = add_set(obj, prefix);
			/*
			 * SET objects store list's count, which is encoded
			 * in symbol's size, together with 'cnt' field hence
			 * that - 1.
			 */
			if (id)
				id->cnt = sym.st_size / sizeof(int) - 1;
		} else {
			pr_err("FAILED unsupported prefix %s\n", prefix);
			return -1;
		}

		if (!id)
			return -1;

		if (id->addr_cnt >= ADDR_CNT) {
			pr_err("FAILED symbol %s crossed the number of allowed lists",
				id->name);
			return -1;
		}
		id->addr[id->addr_cnt++] = sym.st_value;
	}

	return 0;
}

/*
 * LTO can leave multiple seq_file definitions in vmlinux. The BPF
 * iterator helpers expect exactly the one reached through meta->seq.
 * __bpf_md_ptr wraps this field in an anonymous union on arm64.
 */
static uint32_t iter_seq_id(const struct btf *btf, const struct btf_type *meta)
{
	const struct btf_member *m = (const struct btf_member *)(meta + 1);
	const struct btf_type *ptr, *target;
	const char *name;

	if (!BTF_INFO_VLEN(meta->info))
		return 0;
	if (!m->name_off && !m->offset) {
		const struct btf_type *u = btf__type_by_id(btf, m->type);

		if (!u || !btf_is_union(u) || !BTF_INFO_VLEN(u->info))
			return 0;
		m = (const struct btf_member *)(u + 1);
	}

	name = btf__name_by_offset(btf, m->name_off);
	ptr = btf__type_by_id(btf, m->type);
	if (!name || strcmp(name, "seq") || m->offset ||
	    !ptr || btf_kind(ptr) != BTF_KIND_PTR)
		return 0;
	target = btf__type_by_id(btf, ptr->type);
	if (!target || !btf_is_struct(target))
		return 0;
	name = btf__name_by_offset(btf, target->name_off);
	return name && !strcmp(name, "seq_file") ? ptr->type : 0;
}

static int symbols_resolve(struct object *obj)
{
	struct btf_id *seq_file = btf_id__find(obj->structs, "seq_file");
	uint32_t seq_id = 0;
	int err = -1;
	struct btf *btf;
	uint32_t type_cnt, type_id;

	btf = btf__parse(obj->btf ?: obj->path);
	if (!btf) {
		pr_err("FAILED: load BTF from %s\n", obj->btf ?: obj->path);
		return -1;
	}

	type_cnt = btf__get_nr_types(btf);

	/*
	 * Iterate over all BTF types and resolve collected symbols. BTF can
	 * contain duplicate type names (for example when generated from
	 * multiple compilation units), so do not stop early when a counter
	 * reaches zero and keep the first match, mirroring the in-kernel
	 * btf_find_by_name_kind() lookup.
	 */
	for (type_id = 1; type_id <= type_cnt; type_id++) {
		const struct btf_type *type;
		struct btf_id *list, *id;
		const char *str;

		type = btf__type_by_id(btf, type_id);
		if (!type) {
			pr_err("FAILED: malformed BTF, can't resolve type for ID %d\n",
				type_id);
			goto out;
		}

		if (btf_is_func(type))
			list = obj->funcs;
		else if (btf_is_struct(type))
			list = obj->structs;
		else if (btf_is_union(type))
			list = obj->unions;
		else if (btf_is_typedef(type))
			list = obj->typedefs;
		else
			continue;

		if (!list)
			continue;

		str = btf__name_by_offset(btf, type->name_off);
		if (!str) {
			pr_err("FAILED: malformed BTF, can't resolve name for ID %d\n",
				type_id);
			goto out;
		}

		if (seq_file && btf_is_struct(type) && !strcmp(str, "bpf_iter_meta")) {
			uint32_t target = iter_seq_id(btf, type);

			if (!target || (seq_id && seq_id != target)) {
				pr_err("FAILED invalid or ambiguous bpf_iter_meta.seq at ID %u\n",
				       type_id);
				goto out;
			}
			seq_id = target;
		}
		id = btf_id__find(list, str);
		if (id && !id->id)
			id->id = type_id;
	}

	if (seq_id)
		seq_file->id = seq_id;
	err = 0;
out:
	btf__free(btf);
	return err;
}

static int id_patch(struct object *obj, struct btf_id *id)
{
	Elf_Data *data = obj->efile.idlist;
	int *ptr = (int *)data->d_buf;
	int i;

	if (!id->is_set && !id->id) {
		pr_err("FAILED unresolved symbol %s\n", id->name);
		return -EINVAL;
	}

	for (i = 0; i < id->addr_cnt; i++) {
		unsigned long addr = id->addr[i];
		unsigned long idx = addr - obj->efile.idlist_addr;

		pr_debug("patching addr %5lu: ID %7d [%s]\n",
			 idx, id->id, id->name);

		if (idx >= data->d_size || data->d_size - idx < sizeof(int)) {
			pr_err("FAILED patching index %lu out of bounds %lu\n",
				idx, (unsigned long)data->d_size);
			return -1;
		}

		idx = idx / sizeof(int);
		ptr[idx] = id->id;
	}

	return 0;
}

static int __symbols_patch(struct object *obj, struct btf_id *head)
{
	struct btf_id *id;

	for (id = head; id; id = id->next) {
		if (id_patch(obj, id))
			return -1;
	}
	return 0;
}

static int cmp_id(const void *pa, const void *pb)
{
	const int *a = pa, *b = pb;

	return *a - *b;
}

static int sets_patch(struct object *obj)
{
	Elf_Data *data = obj->efile.idlist;
	int *ptr = (int *)data->d_buf;
	struct btf_id *id;

	for (id = obj->sets; id; id = id->next) {
		unsigned long addr, idx;
		int *base;
		int cnt;

		addr = id->addr[0];
		idx  = addr - obj->efile.idlist_addr;

		/* sets are unique */
		if (id->addr_cnt != 1) {
			pr_err("FAILED malformed data for set '%s'\n",
				id->name);
			return -1;
		}

		if (idx >= data->d_size || data->d_size - idx < sizeof(int)) {
			pr_err("FAILED patching set index %lu out of bounds %lu\n",
				idx, (unsigned long)data->d_size);
			return -1;
		}

		idx = idx / sizeof(int);
		base = &ptr[idx] + 1;
		cnt = ptr[idx];

		if (cnt < 0 ||
		    (unsigned long)cnt > (data->d_size - (idx + 1) * sizeof(int)) /
					 sizeof(int)) {
			pr_err("FAILED malformed data for set '%s'\n",
				id->name);
			return -1;
		}

		pr_debug("sorting  addr %5lu: cnt %6d [%s]\n",
			 (idx + 1) * sizeof(int), cnt, id->name);

		qsort(base, cnt, sizeof(int), cmp_id);
	}
	return 0;
}

static int symbols_patch(struct object *obj)
{
	off_t err;

	if (__symbols_patch(obj, obj->structs)  ||
	    __symbols_patch(obj, obj->unions)   ||
	    __symbols_patch(obj, obj->typedefs) ||
	    __symbols_patch(obj, obj->funcs)    ||
	    __symbols_patch(obj, obj->sets))
		return -1;

	if (sets_patch(obj))
		return -1;

	elf_flagdata(obj->efile.idlist, ELF_C_SET, ELF_F_DIRTY);

	err = elf_update(obj->efile.elf, ELF_C_WRITE);
	if (err < 0) {
		pr_err("FAILED elf_update(WRITE): %s\n",
			elf_errmsg(-1));
	}

	pr_debug("update %s for %s\n",
		 err >= 0 ? "ok" : "failed", obj->path);
	return err < 0 ? -1 : 0;
}

static const char * const resolve_btfids_usage =
	"resolve_btfids [<options>] <ELF object>";

enum {
	OPT_BTF = 256,
	OPT_NO_FAIL,
};

int main(int argc, char **argv)
{
	bool no_fail = false;
	struct object obj = {
		.efile = {
			.fd           = -1,
			.idlist_shndx  = -1,
			.symbols_shndx = -1,
		},
	};
	static const struct option btfid_options[] = {
		{ "verbose", no_argument,       NULL, 'v' },
		{ "btf",     required_argument, NULL, OPT_BTF },
		{ "no-fail", no_argument,       NULL, OPT_NO_FAIL },
		{ NULL, 0, NULL, 0 },
	};
	int err = -1;
	int opt;

	while ((opt = getopt_long(argc, argv, "v", btfid_options, NULL)) != -1) {
		switch (opt) {
		case 'v':
			verbose++;
			break;
		case OPT_BTF:
			obj.btf = optarg;
			break;
		case OPT_NO_FAIL:
			no_fail = true;
			break;
		default:
			fprintf(stderr, "Usage: %s\n", resolve_btfids_usage);
			return -1;
		}
	}

	if (argc - optind != 1) {
		fprintf(stderr, "Usage: %s\n", resolve_btfids_usage);
		return -1;
	}

	obj.path = argv[optind];

	if (elf_collect(&obj))
		goto out;

	/*
	 * We did not find .BTF_ids section or symbols section,
	 * nothing to do..
	 */
	if (obj.efile.idlist_shndx == -1 ||
	    obj.efile.symbols_shndx == -1) {
		if (no_fail) {
			err = 0;
			goto out;
		}
		pr_err("FAILED to find needed sections\n");
		goto out;
	}

	if (symbols_collect(&obj))
		goto out;

	if (symbols_resolve(&obj))
		goto out;

	if (symbols_patch(&obj))
		goto out;

	err = 0;
out:
	if (obj.efile.elf)
		elf_end(obj.efile.elf);
	if (obj.efile.fd >= 0)
		close(obj.efile.fd);
	return err;
}
