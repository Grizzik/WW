#pragma once
#include <stdint.h>

#define EI_NIDENT 16
#define EI_CLASS 4
#define ELFCLASS64 2

#define ELFMAG "\177ELF"
#define SELFMAG 4

#define EM_X86_64 62

typedef struct {
	unsigned char e_ident[EI_NIDENT];
	uint16_t e_type;
	uint16_t e_machine;
	uint32_t e_version;
	uint64_t e_entry;
	uint64_t e_phoff;
	uint64_t e_shoff;
	uint32_t e_flags;
	uint16_t e_ehsize;
	uint16_t e_phentsize;
	uint16_t e_phnum;
	uint16_t e_shentsize;
	uint16_t e_shnum;
	uint16_t e_shstrndx;
} Elf64_Ehdr;


