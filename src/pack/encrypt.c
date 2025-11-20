#include "pack.h"
#include "crypto.h"
#include <stdlib.h>
#include <string.h>

int encrypt_text_region(const mapped_elf_t *me, pack_plan_t *plan, const void *crypto_params) {
	const crypto_params_t *cp = (const crypto_params_t *)crypto_params;
	// Allocate output buffer and copy original file
	plan->out_buf = (unsigned char *)malloc(me->size);
	if (!plan->out_buf) return -1;
	plan->out_size = me->size;
	memcpy(plan->out_buf, me->map, me->size);

	// Sanity check on region
	if (plan->text_offset + plan->text_size > me->size || plan->text_size == 0) {
		// Nothing to encrypt; keep as-is
		return 0;
	}

	// Encrypt the executable segment in-place in the output buffer
	unsigned char *region = plan->out_buf + plan->text_offset;
	xtea_ctr_xor(region, (size_t)plan->text_size, cp, 0);
	return 0;
}


