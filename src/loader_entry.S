.text
.p2align 4
.global _start
.type _start, %function
_start:
    /* x0 = orig_sp (argc, argv, envp, auxv)
     * x1 = load_bias (__ehdr_start)
     * x2 = _DYNAMIC
     */
    mov     x0, sp
    adrp    x1, __ehdr_start
    add     x1, x1, :lo12:__ehdr_start
    adrp    x2, _DYNAMIC
    add     x2, x2, :lo12:_DYNAMIC
    /* Ensure 16-byte stack alignment */
    and     sp, x0, #~15
    bl      fp_loader_main
    /* Should not return */
    mov     x8, #94
    mov     x0, #127
    svc     #0

.p2align 4
.global fp_gate_code
.global fp_gate_code_end
fp_gate_code:
    mov     x8, x6
    svc     #0
    ret
    .space  52, 0
    /* Offset 64 (FP_GATE_DISPATCH_OFF): patched at startup with fp_preload_dispatch.
     * The 64/80 layout is asserted in C (loader.c static_assert on the
     * fp_gate_dispatch_slot / fp_gate_clone_entry labels below): GNU as
     * rejects `. - label` in .if, so the check cannot live here. */
    ldr     x16, 1f
    br      x16
1:  .quad   0
    /* Offset 80 (FP_GATE_CLONE_OFF): clone child-start gate.  The caller
     * passes x1 = private stack block with [entry, arg] at its top.  The
     * kernel gives the child SP = x1; the child loads entry/arg, moves SP to
     * the block top (fresh private stack) and branches to the C/asm resume
     * helper, never touching the parent's handler stack.  The parent sees
     * x0 = pid > 0 and returns through x30. */
.global fp_gate_clone_entry
fp_gate_clone_entry:
    mov     x8, x6
    svc     #0
    cbnz    x0, 1f
    ldr     x16, [sp]
    ldr     x17, [sp, #8]
    add     sp, sp, #16
    mov     x0, x17
    br      x16
1:  ret
fp_gate_code_end:
.global fp_gate_dispatch_slot
fp_gate_dispatch_slot = fp_gate_code + 64
.p2align 4
.global fp_rt_sigreturn_trampoline
.type fp_rt_sigreturn_trampoline, %function
fp_rt_sigreturn_trampoline:
    mov     x8, #139
    svc     #0

.p2align 4
.global fp_clone_child_resume
.type fp_clone_child_resume, %function
fp_clone_child_resume:
    /* x0 = copied rt_sigframe (128-byte siginfo + ucontext) on the child's
     * private stack; rt_sigreturn reads the frame at SP. */
    mov     sp, x0
    b       fp_rt_sigreturn_trampoline

.p2align 4
.global fp_jump_to_guest
.type fp_jump_to_guest, %function
fp_jump_to_guest:
    /* x0 = target pc, x1 = target sp */
    mov     x16, x0
    mov     sp, x1
    mov     x0, #0
    br      x16

.p2align 4
.global fp_svc_entry
.type fp_svc_entry, %function
fp_svc_entry:
    /* Stack on entry has [sp, #0] = orig x16, [sp, #8] = orig x17.
     * x17 holds address of code[4] (ldp x16, x17, [sp], #16; b site+4). */
    sub     sp, sp, #256
    stp     x0, x1, [sp, #0]
    stp     x2, x3, [sp, #16]
    stp     x4, x5, [sp, #32]
    stp     x6, x7, [sp, #48]
    stp     x8, x9, [sp, #64]
    stp     x10, x11, [sp, #80]
    stp     x12, x13, [sp, #96]
    stp     x14, x15, [sp, #112]
    stp     x18, x19, [sp, #128]
    stp     x20, x21, [sp, #144]
    stp     x22, x23, [sp, #160]
    stp     x24, x25, [sp, #176]
    stp     x26, x27, [sp, #192]
    stp     x28, x29, [sp, #208]
    stp     x30, x17, [sp, #224]
    mrs     x0, nzcv
    str     x0, [sp, #240]
    /* Frame pointer: x0 = sp; x1 = *(x17 + 8) = resume pc */
    mov     x0, sp
    ldr     x1, [x17, #8]
    bl      fp_svc_dispatch
    str     x0, [sp, #0]
    ldr     x0, [sp, #240]
    msr     nzcv, x0
    ldp     x0, x1, [sp, #0]
    ldp     x2, x3, [sp, #16]
    ldp     x4, x5, [sp, #32]
    ldp     x6, x7, [sp, #48]
    ldp     x8, x9, [sp, #64]
    ldp     x10, x11, [sp, #80]
    ldp     x12, x13, [sp, #96]
    ldp     x14, x15, [sp, #112]
    ldp     x18, x19, [sp, #128]
    ldp     x20, x21, [sp, #144]
    ldp     x22, x23, [sp, #160]
    ldp     x24, x25, [sp, #176]
    ldp     x26, x27, [sp, #192]
    ldp     x28, x29, [sp, #208]
    ldr     x30, [sp, #224]
    ldr     x16, [sp, #232]
    add     sp, sp, #256
    br      x16
.size fp_svc_entry, .-fp_svc_entry

.p2align 4
.global fp_dispatch_on_stack
.type fp_dispatch_on_stack, %function
fp_dispatch_on_stack:
    /* x0..x6 = nr, a0..a5; x7 = new_sp (16-byte aligned) */
    stp     x29, x30, [sp, #-32]!
    str     x19, [sp, #16]
    mov     x29, sp
    mov     x19, sp
    mov     sp, x7
    bl      fp_dispatch_raw
    mov     sp, x19
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.size fp_dispatch_on_stack, .-fp_dispatch_on_stack

.p2align 4
.global fp_dispatch_on_stack_uc
.type fp_dispatch_on_stack_uc, %function
fp_dispatch_on_stack_uc:
    /* x0..x6 = nr, a0..a5; x7 = new_sp; [sp] = ucontext (9th argument).
     * fp_dispatch_raw_uc takes 8 arguments, so ucontext goes in x7. */
    ldr     x8, [sp]
    stp     x29, x30, [sp, #-32]!
    str     x19, [sp, #16]
    mov     x29, sp
    mov     x19, sp
    mov     sp, x7
    mov     x7, x8
    bl      fp_dispatch_raw_uc
    mov     sp, x19
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.size fp_dispatch_on_stack_uc, .-fp_dispatch_on_stack_uc
