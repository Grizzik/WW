.section .text
.globl _start_stub
.type _start_stub, @function
_start_stub:
    ret

.section .rodata
.globl woody_banner
woody_banner:
    .ascii "....WOODY....\n"

