#pragma once

#include <stddef.h>
#include <stdint.h>
#include "elf64_local.h"

typedef struct mapped_elf_s {
	int fd;
	void *map;
	size_t size;
	Elf64_Ehdr *eh;
} mapped_elf_t;

typedef struct pack_plan_s {
	uint64_t text_vaddr;
	uint64_t text_offset;
	uint64_t text_size;
	uint64_t entry_original;
	// output buffer with modifications (encryption/injection)
	unsigned char *out_buf;
	size_t out_size;
} pack_plan_t;

typedef struct pack_metadata_s {
    uint64_t text_vaddr;
    uint64_t text_size;
    uint32_t key[4];
    uint64_t nonce;
    uint64_t entry_original;
} pack_metadata_t;

int map_elf64(int fd, mapped_elf_t *me);
void unmap_elf(mapped_elf_t *me);
int analyze_and_plan(const mapped_elf_t *me, pack_plan_t *plan);

int encrypt_text_region(const mapped_elf_t *me, pack_plan_t *plan, const void *crypto_params);
int inject_stub_and_write(const mapped_elf_t *me, const pack_plan_t *plan, const void *crypto_params, const char *out_path);


