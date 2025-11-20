#include <stdio.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>
#include "pack.h"
#include "crypto.h"

int main(int argc, char **argv) {
	if (argc != 2) {
		fprintf(stderr, "Usage: %s <elf64>\n", argv[0]);
		return 1;
	}

	int fd = open(argv[1], O_RDONLY);
	if (fd < 0) {
		perror("open");
		return 1;
	}

	mapped_elf_t me = {0};
	if (map_elf64(fd, &me) < 0) {
		close(fd);
		return 1;
	}
	close(fd);

	pack_plan_t plan = {0};
	if (analyze_and_plan(&me, &plan) < 0) {
		unmap_elf(&me);
		return 1;
	}

	crypto_params_t cp = {0};
	if (crypto_init_random(&cp) < 0) {
		fprintf(stderr, "Failed to init crypto params\n");
		unmap_elf(&me);
		return 1;
	}
	print_key_stdout(&cp);

	if (encrypt_text_region(&me, &plan, &cp) < 0) {
		fprintf(stderr, "Encryption step failed (placeholder)\n");
		unmap_elf(&me);
		return 1;
	}

	if (inject_stub_and_write(&me, &plan, &cp, "woody") < 0) {
		fprintf(stderr, "Writing output failed (placeholder)\n");
		unmap_elf(&me);
		return 1;
	}

	unmap_elf(&me);
	return 0;
}


