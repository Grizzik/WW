#include "pack.h"
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>
#include <string.h>

int map_elf64(int fd, mapped_elf_t *me) {
    off_t end = lseek(fd, 0, SEEK_END);
    if (end < 0) { perror("lseek"); return -1; }
    if (end < (off_t)sizeof(Elf64_Ehdr)) {
        fprintf(stderr, "File too small to be ELF64\n");
        return -1;
    }
    if (lseek(fd, 0, SEEK_SET) < 0) { perror("lseek"); return -1; }
    void *map = mmap(NULL, (size_t)end, PROT_READ, MAP_PRIVATE, fd, 0);
	if (map == MAP_FAILED) { perror("mmap"); return -1; }
	me->fd = fd;
	me->map = map;
    me->size = (size_t)end;
	me->eh = (Elf64_Ehdr *)map;

	if (memcmp(me->eh->e_ident, ELFMAG, SELFMAG) != 0) {
		fprintf(stderr, "Not an ELF file\n");
		return -1;
	}
	if (me->eh->e_ident[EI_CLASS] != ELFCLASS64) {
		fprintf(stderr, "File architecture not suported. x86_64 only\n");
		return -1;
	}
	if (me->eh->e_machine != EM_X86_64) {
		fprintf(stderr, "File architecture not suported. x86_64 only\n");
		return -1;
	}
	return 0;
}

void unmap_elf(mapped_elf_t *me) {
	if (me->map && me->map != MAP_FAILED) munmap(me->map, me->size);
	me->map = NULL;
	me->size = 0;
	me->eh = NULL;
}

int analyze_and_plan(const mapped_elf_t *me, pack_plan_t *plan) {
	plan->entry_original = me->eh->e_entry;
	plan->text_vaddr = 0;
	plan->text_offset = 0;
	plan->text_size = 0;

	// Locate executable PT_LOAD segment as a proxy for .text region
	if (me->eh->e_phoff == 0 || me->eh->e_phnum == 0) {
		fprintf(stderr, "No program headers found\n");
		return -1;
	}
	const uint8_t *base = (const uint8_t *)me->map;
	const uint8_t *phdrs = base + me->eh->e_phoff;
	for (uint16_t i = 0; i < me->eh->e_phnum; i++) {
		// We don't define full Elf64_Phdr struct; read fields by offsets:
		// layout: type(4) flags(4) offset(8) vaddr(8) paddr(8) filesz(8) memsz(8) align(8)
		const uint8_t *ph = phdrs + i * me->eh->e_phentsize;
		uint32_t p_type = *(const uint32_t *)(ph + 0);
		uint32_t p_flags = *(const uint32_t *)(ph + 4);
		uint64_t p_offset = *(const uint64_t *)(ph + 8);
		uint64_t p_vaddr = *(const uint64_t *)(ph + 16);
		uint64_t p_filesz = *(const uint64_t *)(ph + 32);

		const uint32_t PT_LOAD = 1;
		const uint32_t PF_X = 0x1; // execute
		if (p_type == PT_LOAD && (p_flags & PF_X)) {
			plan->text_vaddr = p_vaddr;
			plan->text_offset = p_offset;
			plan->text_size = p_filesz;
			return 0;
		}
	}
	fprintf(stderr, "No executable PT_LOAD segment found\n");
	return -1;
}


