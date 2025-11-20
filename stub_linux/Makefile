CC := gcc
CFLAGS := -Wall -Wextra -O2 -nostdlib -static -fno-asynchronous-unwind-tables -fno-stack-protector
LDFLAGS := -Wl,-N -Wl,--build-id=none -Wl,-Ttext=0 -s

all: stub.bin

stub.elf: woody_stub.S
	$(CC) $(CFLAGS) woody_stub.S -o $@ $(LDFLAGS)

stub.bin: stub.elf
	objcopy -O binary $< $@

clean:
	rm -f stub.elf stub.bin


