/*
 * Copyright (c) 2026 Ruslan Zalata <rz@fabmicro.ru>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <sys/param.h>
#include <sys/module.h>
#include <sys/sysctl.h>
#include <sys/stat.h>

#include <err.h>
#include <gelf.h>
#include <errno.h>
#include <fcntl.h>
#include <libelf.h>
#include <libxo/xo.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sysexits.h>
#include <unistd.h>

#define	BINARY		"_binary_"
#define	BINARY_START	"_start"
#define	DEPEND_ON	"_depend_on_"
#define	METADATA	"_metadata"
#define	MODULE_PATH	"kern.module_path"
#define	MODULE_PNP	"_module_pnp_"
#define	SYSCTL		"sysctl__"
#define	VERSION		"_version"

/*
 * By default print all the info we can extract.
 * Verbosity is turned off.
 */
static bool	print_bin;
static bool	print_pnp;
static bool	print_ver;
static bool	verbose;

/*
 * Perform relocation for given section number and address.
 */
static void
rela_sym(Elf *elf, GElf_Sym *sym, void *addr)
{
	Elf_Scn *scn = NULL;

	if (verbose)
		printf("\tRela for: section #%hu, value = 0x%zx, "
		    "addr = %p, size = %zu", sym->st_shndx, sym->st_value,
		    addr, sym->st_size);
	
	while ((scn = elf_nextscn(elf, scn)) != NULL) {
		GElf_Shdr sh;

		if (gelf_getshdr(scn, &sh) == NULL) {
			xo_warnx("no section header for %p", scn);
			continue;
		}
		if (sh.sh_type != SHT_RELA && sh.sh_type != SHT_REL)
			continue;
		if (sh.sh_info != sym->st_shndx)
			continue;
		if (sh.sh_entsize == 0)
			continue; /* bogus entry */

		/* We found .rel.rodata or .rela.rodata section */
		size_t count = sh.sh_size / sh.sh_entsize;
		    
		if (verbose)
			printf("\tFound rela table for .rodata: entsize = %zu,"
			    " count = %zu\n",
			    sh.sh_entsize, count);
		    
		Elf_Data *data = elf_getdata(scn, NULL);
		if (data == NULL)
			xo_errx(EX_DATAERR, "Cannot get rela for sect #%hu: %s",
			    sym->st_shndx, elf_errmsg(elf_errno()));

		for (size_t i = 0; i < count; i++) {
			if (sh.sh_type == SHT_RELA) {
				GElf_Sym target_sym;
				GElf_Rela rela;

				gelf_getrela(data, i, &rela);
				size_t sym_idx = GELF_R_SYM(rela.r_info);

				if (rela.r_offset >= sym->st_value &&
				    rela.r_offset < sym->st_value + sym->st_size) {
					if (verbose)
					    printf("\tRela[%lu] r_offset = 0x%zx,"
					        " sym_idx = %zu, r_addend = 0x%zx\n",
						i, rela.r_offset, sym_idx,
						rela.r_addend);
					void *base = addr - sym->st_value;
					void *entry = base + rela.r_offset;
					void *val = base + rela.r_addend;
					memcpy(entry, &val, sizeof(void*));
				}
			}
			if (sh.sh_type == SHT_REL) {
				GElf_Sym target_sym;
				GElf_Rel rel;

				gelf_getrel(data, i, &rel);
				size_t sym_idx = GELF_R_SYM(rel.r_info);

				if (rel.r_offset >= sym->st_value &&
				    rel.r_offset < sym->st_value + sym->st_size) {
					if (verbose)
					    printf("\tRel[%lu] r_offset = 0x%zx,"
					        " sym_idx = %zu\n",
						i, rel.r_offset, sym_idx);
					void *base = addr - sym->st_value;
					void *entry = base + rel.r_offset;
					*(size_t*)entry = (size_t)base +
						*(size_t*)entry;
				}
			}
		}
	}
}

static void
usage(void)
{
	xo_error("usage: %s [-abprv] file ...\n", getprogname());
	xo_close_container("kldinfo");
	xo_finish();
	exit(EX_USAGE);
}

/*
 * Extract binary blob name, offset and size from symbol and fine-print them.
 */
static void
fineprint_binary(char *sym_name, char *subs, size_t offset, size_t size)
{
	char *bin_name = sym_name + sizeof(BINARY) - 1;
	int bin_name_len = subs - sym_name - sizeof(BINARY) + 1;

	xo_open_instance("binary");
	xo_emit("BINARY: {:binary/%-28.*s/%.*s} "
	    "OFFSET:  {:offset/0x%-26lx/0x%lx} "
	    "SIZE:    {:size/0x%-26lx/0x%lx}\n",
	    bin_name_len, bin_name, offset, size);
	xo_close_instance("binary");
}

/*
 * Extract KObj name from sym_name, dependency from subs and fine-print them.
 */
static void
fineprint_depend(char *sym_name, char *subs, uint32_t ver1, uint32_t ver2,
    uint32_t ver3)
{
	char *dep_name = subs + sizeof(DEPEND_ON) - 1;
	char *mod_name = sym_name + 1;
	int mod_name_len = subs - sym_name - 1;

	xo_open_instance("dependency");
	xo_emit("OBJECT: {:object/%-28.*s/%.*s} DEPENDS: {:depends/%-28s/%s} "
	        "VERSION: {:ver_pref/%7u} {:ver_min/%7u} {:ver_max/%7u}\n",
		mod_name_len, mod_name, dep_name, ver1, ver2, ver3);
	xo_close_instance("dependency");
}

/*
 * Extract and fine-print pnp info.
 */
static void
fineprint_pnp(char *sym_name, void *addr, size_t size)
{
	char *pnp_name = sym_name + sizeof(MODULE_PNP) - 1;
	int pnp_name_len = strlen(pnp_name);

	xo_open_instance("pnp");
	xo_emit("PNP:    {:pnp/%-28.*s/%.*s} "
	    "ADDR:  {:addr/0x%-26lx/0x%lx} "
	    "SIZE:    {:size/0x%-26lx/0x%lx}\n",
	    pnp_name_len, pnp_name, addr, size);
	xo_close_instance("pnp");
	if (verbose) {
		for (int i = 0; i < size; i++)
			printf("0x%02X (%c) ", *((char*)addr + i), *((char*)addr + i)); 
		printf("\n");
		printf("\tpnp.descr = %s, pnp.bus = %s\n",
			((struct mod_pnp_match_info*)addr)->descr,
			((struct mod_pnp_match_info*)addr)->bus);
	}
}

/*
 * Extract KObj name from sym_name and fine-print its version number.
 */
static void
fineprint_version(char *sym_name, char *subs, uint32_t ver1)
{
	char *obj_name = sym_name + 1;
	int obj_name_len = subs - sym_name - 1;

	xo_open_instance("module");
	xo_emit("MODULE: {:module/%-28.*s/%.*s} VERSION: {:version/%-7u/%u}\n",
		obj_name_len, obj_name, ver1);
	xo_close_instance("module");
}

/*
 * Search for module file by its name. If name is a pathname,
 * return this same name. Otherwise, search for .ko in directories set
 * by kern.module_path sysctl variable for matching module name.
 */
static char *
find_module_file(char *name)
{
	static char mod_file[MAXPATHLEN];
	char *module_path;
	size_t module_path_len = 0;

	/* name is a file pathnames, use it! */
	if (index(name, '/') != NULL)
		return (name);
	if (sysctlbyname(MODULE_PATH, NULL, &module_path_len, NULL, 0) != 0)
		xo_err(EX_OSFILE, "can't get sysctl %s size", MODULE_PATH);
	if ((module_path = malloc(module_path_len)) == NULL)
		xo_err(EX_OSERR, "can't malloc %zu bytes", module_path_len);
	if (sysctlbyname(MODULE_PATH, module_path,
			&module_path_len, NULL, 0) != 0)
		xo_err(EX_OSFILE, "can't get sysctl %s value", MODULE_PATH);
	if (verbose)
		printf("Searching module name %s in module_path: %s\n",
			name, module_path);

	struct stat sb;
	char *path;
	size_t found = 0;
	bool add_ko = false;

	if (strstr(name, ".ko") == NULL)
		add_ko = true;

	while ((path = strsep(&module_path, ";")) != NULL) {
		if (snprintf(mod_file, MAXPATHLEN, "%s/%s%s", path, name,
		    add_ko ? ".ko" : "") >= MAXPATHLEN)
			continue;	/* coined file pathname is too long */
		if (verbose)
			printf("PATH: %s, mod_file: %s\n", path, mod_file);
		if (stat(mod_file, &sb) == 0) {
			found = 1;
			break;
		}
	}
	free(module_path);
	if (found) {
		if (verbose)
			printf("FOUND: %s\n", mod_file);
		return (mod_file);
	}
	if (verbose)
		printf("Module %s not found in module_path!\n", name);

	return (NULL);
}

/*
 * Parse ELF header of a given KLD module file, then search for available
 * Kernel Loadable objects, extract and show their dependency and version
 * information.
 */
static void
process_module_file(char *filename)
{
	Elf_Scn *elf_scn = NULL;
	Elf *elf;
	size_t binary_count = 0, deps_count = 0, pnp_count = 0, scn_stab = 0;
	int fd;

	if ((fd = open(filename, O_RDONLY)) < 0)
		xo_err(EX_NOINPUT, "can't open ELF file %s", filename);
	if ((elf = elf_begin(fd, ELF_C_READ, (Elf *) 0)) == 0)
		xo_errx(EX_DATAERR, "ELF read error: %s", elf_errmsg(elf_errno()));
	if (elf_getshdrstrndx(elf, &scn_stab) < 0)
		xo_errx(EX_DATAERR, "ELF has no string table: %s",
		    elf_errmsg(elf_errno()));
	if (verbose)
		printf("Section names are in section #%lu\n", scn_stab);

	GElf_Ehdr ehdr;
	GElf_Shdr sh;

	/*
	 * For simplicity, we do not allow processing modules of a different
	 * ELF class than this machine.
	 */

	gelf_getehdr(elf, &ehdr);
	if (ehdr.e_ident[EI_CLASS] == ELFCLASS32 && sizeof(void*) == 8)
		xo_errx(EX_DATAERR, "Cannot process ELF32 on 64 bit machine!");
	if (ehdr.e_ident[EI_CLASS] == ELFCLASS64 && sizeof(void*) == 4)
		xo_errx(EX_DATAERR, "Cannot process ELF64 on 32 bit machine!");

	xo_open_instance("file");
	xo_emit("FILE: {:filename/%s}\n", filename);
	xo_open_list("items");

	while ((elf_scn = elf_nextscn(elf, elf_scn))) {
		if (gelf_getshdr(elf_scn, &sh) == NULL) {
			xo_warnx("no section header for %p", elf_scn);
			continue;
		}

		char *name = elf_strptr(elf, scn_stab, sh.sh_name);
		size_t stab = sh.sh_link;

		if (verbose)
			printf("Elf Section: name = %s, addr = 0x%lx"
				", stab = #%zu\n", name, sh.sh_addr, stab);

		Elf_Data *elf_data = NULL;

		while ((elf_data = elf_getdata(elf_scn, elf_data))) {
			if (verbose)
				printf("  Elf Data: off = 0x%lx, size = 0x%lu,"
					" type = %u\n",
					elf_data->d_off, elf_data->d_size,
					elf_data->d_type);
			if (strncmp(name, ".symtab", 7) != 0)
				continue;

			/* Extract symbols from .symtab section */

			GElf_Sym sym;
			size_t i = 0;

			while (gelf_getsym(elf_data, i++, &sym) == &sym) {

				/* Check is read symbol of a proper type */
				if (GELF_ST_TYPE(sym.st_info) != STT_OBJECT)
					continue;
				char *sym_name =
					elf_strptr(elf, stab, sym.st_name);
				if (verbose)
					printf("  Symbol = %s, info = 0x%02X,"
					    " sect = #%u, size = %lu,"
					    " addr = 0x%lx\n",
					    sym_name, sym.st_info, sym.st_shndx,
					    sym.st_size, sym.st_value);

				/* Access section of symbol data */
				Elf_Scn *scn = elf_getscn(elf, sym.st_shndx);
				if (scn == NULL) {
					if (verbose)
						printf("    "
						    "Cannot get section #%u\n",
						    sym.st_shndx);
					continue;
				}
				if (gelf_getshdr(scn, &sh) == NULL) {
					if (verbose)
						printf("\t\t"
						    "Cannot get SH for #%u\n",
						    sym.st_shndx);
					continue;
				}
				Elf_Data *data = elf_getdata(scn, NULL);
				if (data == NULL) {
					if (verbose)
						printf("    "
						    "Cannot get data for #%u\n",
						    sym.st_shndx);
					continue;
				}
				if (data->d_buf == NULL) {
					if (verbose)
						printf("    "
						  "No data buf for sec #%u\n",
						  sym.st_shndx);
					continue;
				}

				uint8_t *addr = (uint8_t *)data->d_buf +
				    sym.st_value - sh.sh_addr;
				uint32_t ver1, ver2, ver3;

				memcpy(&ver1, addr + 0, sizeof(ver1));
				memcpy(&ver2, addr + 4, sizeof(ver2));
				memcpy(&ver3, addr + 8, sizeof(ver3));
				if (verbose)
					printf("    "
					    "ver1 = 0x%0x (%u), "
					    "ver2 = 0x%0x (%u), "
					    "ver3 = 0x%0x (%u)\n",
					    ver1, ver1, ver2, ver2, ver3, ver3);

				char *subs;

				/* Kobj symbols begin with underscore */
				if (sym_name[0] != '_')
					continue;
				/* Hide metadata symbols */
				if (strstr(sym_name, METADATA) != NULL)
					continue;
				/* Hide sysctl objects */
				if (strstr(sym_name, SYSCTL) != NULL)
					continue;
				if ((subs = strstr(sym_name, DEPEND_ON)) != NULL) {
					fineprint_depend(sym_name, subs, ver1,
					    ver2, ver3);
					deps_count++;
					continue;
				}
				if (print_bin &&
				    strstr(sym_name, BINARY) != NULL) {
				    subs = strstr(sym_name, BINARY_START);
					if (subs != NULL) {
						fineprint_binary(sym_name, subs,
						    sym.st_value, sym.st_size);
						binary_count++;
						continue;
					}
				}
				if (print_pnp && strstr(sym_name, MODULE_PNP) != NULL) {
					rela_sym(elf, &sym, addr);
					fineprint_pnp(sym_name, addr, sym.st_size);
					pnp_count++;
					continue;
				}
				if (print_ver &&
				   (subs = strstr(sym_name, VERSION)) != NULL)
					fineprint_version(sym_name, subs, ver1);
			}
		}
	}
	elf_end(elf);
	xo_close_list("items");
	if (deps_count)
		xo_emit("DEPS_COUNT: {:deps_count/%d}\n", deps_count);
	if (binary_count)
		xo_emit("BINARY_COUNT: {:binary_count/%d}\n", binary_count);
	if (pnp_count)
		xo_emit("PNP_COUNT: {:pnp_count/%d}\n", pnp_count);
	xo_close_instance("file");
}

/*
 * This utility prints dependency and version info for given list of modules
 * by parsing ELF header of each module file and extracting data from symbols.
 * It finds module(s) either by searching .ko file with same name in directories
 * set by kern.module_path sysctl variable, or by using name as a file name if
 * it's a pathname. Can be used to show built-in modules in kernel file.
 */
int
main(int argc, char *argv[])
{
	char *filename;
	int opt;

	argc = xo_parse_args(argc, argv);
	if (argc < 0)
		exit(EX_SOFTWARE);
	xo_open_container("kldinfo");

	if (elf_version(EV_CURRENT) == EV_NONE)
		xo_errx(EX_SOFTWARE, "ELF library too old");

	while ((opt = getopt(argc, argv, "abprv")) != -1) {
		switch (opt) {
			break;
		case 'a':
			print_bin = true;
			print_pnp = true;
			print_ver = true;
			break;
		case 'b':
			print_bin = true;
			break;
		case 'p':
			print_pnp = true;
			break;
		case 'r':
			print_ver = true;
			break;
		case 'v':
			verbose = true;
			break;
		default:
			usage();
		}
	}
	argc -= optind;
	argv += optind;

	if (argc == 0)
		usage();
	while (argc-- != 0) {
		if ((filename = find_module_file(*argv)) == NULL)
			xo_errx(EX_NOINPUT, "can't find file for %s", *argv);
		process_module_file(filename);
		argv++;
	}
	xo_close_container("kldinfo");
	xo_finish();
	exit(EX_OK);
}
