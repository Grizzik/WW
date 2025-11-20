#include "pack.h"
#include <stdio.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <stdlib.h>
#include <string.h>
#include "crypto.h"

static int file_exists(const char *p) {
	struct stat st; return stat(p, &st) == 0 && S_ISREG(st.st_mode);
}

static int append_stub_and_repoint(const mapped_elf_t *me, unsigned char **pbuf, size_t *psz, const pack_metadata_t *meta) {
    (void)me;
    const char *stub_path = "stub_linux/stub.bin";
	if (!file_exists(stub_path)) return 0; // no-op if no stub available

	int fd = open(stub_path, O_RDONLY);
	if (fd < 0) return 0;
	struct stat st; if (fstat(fd, &st) < 0) { close(fd); return 0; }
	size_t stub_sz = (size_t)st.st_size;
	unsigned char *stub = (unsigned char *)malloc(stub_sz);
	if (!stub) { close(fd); return 0; }
	ssize_t rd = read(fd, stub, stub_sz); close(fd);
	if (rd != (ssize_t)stub_sz) { free(stub); return 0; }

    // Grow buffer and append stub first
    unsigned char *newbuf = (unsigned char *)realloc(*pbuf, *psz + stub_sz);
    if (!newbuf) { free(stub); return -1; }
    memcpy(newbuf + *psz, stub, stub_sz);
    free(stub);

	// Update program header for last executable PT_LOAD to include stub
	Elf64_Ehdr *eh = (Elf64_Ehdr *)newbuf;
	unsigned char *phdrs = newbuf + eh->e_phoff;
	const uint32_t PT_LOAD = 1;
	const uint32_t PF_X = 0x1;
	uint64_t chosen_offset = 0, chosen_vaddr = 0, chosen_filesz = 0;
	uint16_t chosen_i = (uint16_t)-1;
	for (uint16_t i = 0; i < eh->e_phnum; i++) {
		unsigned char *ph = phdrs + i * eh->e_phentsize;
		uint32_t p_type = *(uint32_t *)(ph + 0);
		uint32_t p_flags = *(uint32_t *)(ph + 4);
		uint64_t p_offset = *(uint64_t *)(ph + 8);
		uint64_t p_vaddr = *(uint64_t *)(ph + 16);
		uint64_t p_filesz = *(uint64_t *)(ph + 32);
		if (p_type == PT_LOAD && (p_flags & PF_X)) {
			// choose the one that ends latest in file
			if (p_offset + p_filesz >= chosen_offset + chosen_filesz) {
				chosen_offset = p_offset; chosen_vaddr = p_vaddr; chosen_filesz = p_filesz; chosen_i = i;
			}
		}
	}
	if (chosen_i == (uint16_t)-1) { *pbuf = newbuf; *psz = *psz + stub_sz; return 0; }

	unsigned char *ph = phdrs + chosen_i * eh->e_phentsize;
	uint64_t *p_filesz = (uint64_t *)(ph + 32);
	uint64_t *p_memsz = (uint64_t *)(ph + 40);
	uint64_t *p_align = (uint64_t *)(ph + 48);
	uint64_t align = *p_align ? *p_align : 0x1000;

	// Align file growth to p_align
	uint64_t old_end_off = chosen_offset + chosen_filesz;
	uint64_t pad = (align ? ((align - (old_end_off % align)) % align) : 0);

	// Insert padding bytes if needed
	if (pad) {
		unsigned char *grown = (unsigned char *)realloc(newbuf, *psz + pad);
		if (!grown) { free(newbuf); return -1; }
		memset(grown + *psz, 0, pad);
		newbuf = grown;
		*psz += pad;
	}

    // Append metadata blob after padding + stub
    size_t add = pad + sizeof(*meta);
    unsigned char *grown2 = (unsigned char *)realloc(newbuf, *psz + add);
    if (!grown2) { free(newbuf); return -1; }
    newbuf = grown2;
    if (pad) memset(newbuf + *psz, 0, pad);
    memcpy(newbuf + *psz + pad, meta, sizeof(*meta));

	// Update sizes
    *p_filesz += pad + stub_sz + sizeof(*meta);
    *p_memsz += pad + stub_sz + sizeof(*meta);

	// Repoint entry to start of appended stub
    uint64_t new_entry = chosen_vaddr + chosen_filesz + pad;
	eh->e_entry = new_entry;

	*pbuf = newbuf;
    *psz = *psz + add; // stub already appended earlier
	return 0;
}

int inject_stub_and_write(const mapped_elf_t *me, const pack_plan_t *plan, const void *crypto_params, const char *out_path) {
	(void)crypto_params;
	unsigned char *buf = plan->out_buf ? plan->out_buf : (unsigned char *)me->map;
	size_t len = plan->out_buf ? plan->out_size : me->size;

	// Try to inject stub if available (Linux path); safe no-op on macOS if stub.bin absent
	unsigned char *work = (unsigned char *)malloc(len);
	if (!work) return -1;
	memcpy(work, buf, len);
    pack_metadata_t meta;
    meta.text_vaddr = plan->text_vaddr;
    meta.text_size = plan->text_size;
    const crypto_params_t *cp = (const crypto_params_t *)crypto_params;
    meta.key[0] = cp->key[0]; meta.key[1] = cp->key[1]; meta.key[2] = cp->key[2]; meta.key[3] = cp->key[3];
    meta.nonce = cp->nonce;
    meta.entry_original = plan->entry_original;
    if (append_stub_and_repoint(me, &work, &len, &meta) < 0) { free(work); return -1; }

	int out = open(out_path, O_CREAT | O_TRUNC | O_WRONLY, 0755);
	if (out < 0) { perror("open(out)"); free(work); return -1; }
	ssize_t total = 0;
	while ((size_t)total < len) {
		ssize_t w = write(out, work + total, len - (size_t)total);
		if (w <= 0) { perror("write"); close(out); free(work); return -1; }
		total += w;
	}
	close(out);
	free(work);
	return 0;
}


