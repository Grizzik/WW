.section .text
.global _start
_start:
    /* write(1, banner, 15) */
    mov $1, %rax
    mov $1, %rdi
    lea banner(%rip), %rsi
    mov $15, %rdx
    syscall

    /* RIP-relative pointer to metadata placed right after this stub in file */
    lea metadata(%rip), %rbx

    /* Load metadata fields */
    mov 0(%rbx), %rdi          /* text_vaddr */
    mov 8(%rbx), %rsi          /* text_size */
    lea 16(%rbx), %r8          /* &key[0] */
    mov 32(%rbx), %r9          /* nonce (64) */
    mov 40(%rbx), %r10         /* entry_original */

    /* mprotect(text_vaddr_page, size_rounded, PROT_READ|PROT_WRITE|PROT_EXEC) */
    mov %rdi, %rcx
    mov $0x1000, %rax
    mov %rcx, %rdx
    xor %rdx, %rdx
    /* page align down: rdi = addr & ~0xfff */
    mov %rcx, %rdi
    and $~0xfff, %rdi
    /* size += (addr - aligned) */
    sub %rdi, %rcx
    add %rcx, %rsi
    /* round up size to 0x1000 */
    mov %rsi, %rcx
    add $0xfff, %rcx
    and $~0xfff, %rcx
    mov %rcx, %rsi
    /* syscall mprotect=10 */
    mov $10, %rax
    mov $7, %rdx               /* PROT RWX */
    syscall

    /* Decrypt in-place using XTEA-CTR: rdi=text, rsi=len, r8=key ptr, r9=nonce */
    xor %rcx, %rcx             /* counter0 = 0 */
    call xtea_ctr_xor_stub

    /* Restore RX permissions: mprotect(text_page, size_rounded, PROT_READ|PROT_EXEC) */
    mov $10, %rax
    mov $5, %rdx               /* PROT RX */
    syscall

    /* Jump to entry_original */
    jmp *%r10

/* XTEA block + CTR XOR (64-bit block) */
xtea_block_stub:
    /* args: rdi -> v[0..1] in regs? We’ll implement pure register version */
    /* Not reused standalone; define inside CTR loop instead */
    ret

xtea_ctr_xor_stub:
    /* rdi=buf, rsi=len, r8=&key[0], r9=nonce, rcx=counter */
    push %rbx
    push %rbp
    push %r12
    push %r13
    push %r14
    push %r15

    mov %rdi, %r12             /* buf */
    mov %rsi, %r13             /* len */
    mov %r8,  %r14             /* key ptr */
    mov %r9,  %r15             /* nonce */
    xor %rax, %rax

.L_loop_bytes:
    cmp $0, %r13
    je .L_done
    /* generate 8-byte keystream from xtea(nonce ^ counter) */
    mov %r15, %rbx
    xor %rcx, %rbx             /* ctr mixed */
    /* v0 = low32, v1 = high32 */
    mov %ebx, %edi
    shr $32, %rbx
    mov %ebx, %esi
    /* load key */
    mov 0(%r14), %r8d
    mov 4(%r14), %r9d
    mov 8(%r14), %r10d
    mov 12(%r14), %r11d
    xor %edx, %edx
    mov $0x9E3779B9, %edx      /* delta */
    xor %eax, %eax             /* sum */
    mov $32, %ebp
.L_xtea_rounds:
    /* v0 += (((v1<<4) ^ (v1>>5)) + v1) ^ (sum + k[sum & 3]); */
    mov %esi, %eax
    shl $4, %eax
    mov %esi, %ebx
    shr $5, %ebx
    xor %ebx, %eax
    add %esi, %eax
    /* k[sum&3] */
    mov %ecx, %ebx
    and $3, %ebx
    mov %r8d, %edx
    cmp $0, %ebx
    je .L_k_ok0
    mov %r9d, %edx
    cmp $1, %ebx
    je .L_k_ok1
    mov %r10d, %edx
    cmp $2, %ebx
    je .L_k_ok2
    mov %r11d, %edx
.L_k_ok2:
.L_k_ok1:
.L_k_ok0:
    add %ecx, %edx
    xor %edx, %eax
    add %eax, %edi
    /* sum += delta */
    add $0x9E3779B9, %ecx
    /* v1 += (((v0<<4) ^ (v0>>5)) + v0) ^ (sum + k[(sum>>11)&3]); */
    mov %edi, %eax
    shl $4, %eax
    mov %edi, %ebx
    shr $5, %ebx
    xor %ebx, %eax
    add %edi, %eax
    mov %ecx, %ebx
    shr $11, %ebx
    and $3, %ebx
    mov %r8d, %edx
    cmp $0, %ebx
    je .L_k2_ok0
    mov %r9d, %edx
    cmp $1, %ebx
    je .L_k2_ok1
    mov %r10d, %edx
    cmp $2, %ebx
    je .L_k2_ok2
    mov %r11d, %edx
.L_k2_ok2:
.L_k2_ok1:
.L_k2_ok0:
    add %ecx, %edx
    xor %edx, %eax
    add %eax, %esi

    dec %ebp
    jnz .L_xtea_rounds

    /* now v0 (edi), v1 (esi) form 8 bytes keystream in little endian */
    /* XOR up to 8 bytes or remaining length */
    mov %edi, %eax
    mov %esi, %ebx
    mov $0, %edx
    mov $0, %ebp
.L_xor8:
    cmp $8, %ebp
    je .L_inc_ctr
    cmp $0, %r13
    je .L_done
    mov %al, %dl
    xor %dl, (%r12)
    inc %r12
    dec %r13
    shr $8, %rax
    inc %ebp
    cmp $4, %ebp
    jne .L_xor8
    /* switch to high dword */
    mov %ebx, %eax
    jmp .L_xor8

.L_inc_ctr:
    inc %rcx
    jmp .L_loop_bytes

.L_done:
    pop %r15
    pop %r14
    pop %r13
    pop %r12
    pop %rbp
    pop %rbx
    ret

.section .rodata
banner: .ascii "....WOODY....\n"
/* Metadata blob is appended by packer immediately after stub.bin in file */
metadata:
    .quad 0,0,0,0,0 /* placeholders; actual data read via RIP points to this offset */

