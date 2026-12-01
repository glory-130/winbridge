.text
.globl nt_write_file
.def nt_write_file; .scl 2; .type 32; .endef
nt_write_file:
    movq %rcx, %r10
    movl $0x1000, %eax
    syscall
    ret

.globl nt_terminate_process
.def nt_terminate_process; .scl 2; .type 32; .endef
nt_terminate_process:
    movq %rcx, %r10
    movl $0x1001, %eax
    syscall
    ud2
