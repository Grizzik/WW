#pragma once

#include <stdint.h>
#include <stddef.h>

typedef struct crypto_params_s {
	uint32_t key[4];
	uint64_t nonce;
} crypto_params_t;

int crypto_init_random(crypto_params_t *cp);
void xtea_block(uint32_t v[2], const uint32_t k[4]);
void xtea_ctr_xor(uint8_t *buf, size_t len, const crypto_params_t *cp, uint64_t counter0);
void print_key_stdout(const crypto_params_t *cp);


