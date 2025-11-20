#include "crypto.h"
#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>

void xtea_block(uint32_t v[2], const uint32_t k[4]) {
	uint32_t v0 = v[0], v1 = v[1], sum = 0, delta = 0x9E3779B9;
	for (unsigned i = 0; i < 32; i++) {
		v0 += (((v1 << 4) ^ (v1 >> 5)) + v1) ^ (sum + k[sum & 3]);
		sum += delta;
		v1 += (((v0 << 4) ^ (v0 >> 5)) + v0) ^ (sum + k[(sum >> 11) & 3]);
	}
	v[0] = v0;
	v[1] = v1;
}

static void gen_keystream(uint64_t ctr, const uint32_t k[4], uint8_t out[8]) {
	uint32_t v[2] = { (uint32_t)ctr, (uint32_t)(ctr >> 32) };
	xtea_block(v, k);
	for (int i = 0; i < 4; i++) out[i] = ((uint8_t *)&v[0])[i];
	for (int i = 0; i < 4; i++) out[4 + i] = ((uint8_t *)&v[1])[i];
}

void xtea_ctr_xor(uint8_t *buf, size_t len, const crypto_params_t *cp, uint64_t counter0) {
	uint64_t ctr = counter0;
	size_t i = 0;
	while (i < len) {
		uint8_t ks[8];
		gen_keystream(cp->nonce ^ ctr, cp->key, ks);
		for (int j = 0; j < 8 && i < len; j++, i++) buf[i] ^= ks[j];
		ctr++;
	}
}

int crypto_init_random(crypto_params_t *cp) {
	int fd = open("/dev/urandom", O_RDONLY);
	if (fd < 0) return -1;
	ssize_t r1 = read(fd, cp->key, sizeof(cp->key));
	ssize_t r2 = read(fd, &cp->nonce, sizeof(cp->nonce));
	close(fd);
	return (r1 == (ssize_t)sizeof(cp->key) && r2 == (ssize_t)sizeof(cp->nonce)) ? 0 : -1;
}

void print_key_stdout(const crypto_params_t *cp) {
	printf("key_value: %08X%08X%08X%08X%016lX\n",
		cp->key[0], cp->key[1], cp->key[2], cp->key[3], (unsigned long)cp->nonce);
}


