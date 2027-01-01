/* A53 key hook for encrypted FPKG reads, linked at FPKG_KEY_HOOK_VA.
 * x8-x17 are caller-saved at the two entry points. */
#include "fpkg-keytab.h"
#include "fpkg_key_hook.h"

#define READ_HELPER  0x04e5b960
#define DECRYPT      0x04e57aa4
#define COPY_CMD     0x04e2b0b8
#define TAG_CMD      0x04e566e4

#define CMAC_SKIP    0x7fe
#define MARK_BIT     11
#define COPY_ENGINE  0x0a

.arch armv8-a
.section .text, "ax"
.balign 8

.global fpkg_key_hook_start
fpkg_key_hook_start:
#define STOCK(va) (fpkg_key_hook_start + ((va) - FPKG_KEY_HOOK_VA))

/* Replaces the read helper's branch at runtime-cave word 10. All paths fall
 * through to the stock helper. */
mark:
    ldr w16, [sp, #0x20]
    cmp w16, #FPKG_KEYTAB_CMAC_ID
    b.ne .Lhelper
    ldr w16, [sp, #0x18]
    sub w15, w16, #FPKG_KEYTAB_FIRST_ID
    cmp w15, #(FPKG_KEYTAB_LAST_ID - FPKG_KEYTAB_FIRST_ID)
    b.hi .Lhelper
    tbnz w15, #0, .Lhelper
    /* The buffer bus address and PASID must match the kernel layout. A wrong
     * source address would corrupt the copy command. */
    ldr x17, STOCK(FPKG_KEYTAB_A53_BASE_VA)
    movz x15, #0x1000, lsl #16
    movk x15, #0x0001, lsl #48
    cmp x17, x15
    b.ne .Lhelper
    orr w16, w16, #(1 << MARK_BIT)
    str w16, [sp, #0x18]
    mov w16, #CMAC_SKIP
    str w16, [sp, #0x20]
.Lhelper:
    b STOCK(READ_HELPER)

.if (. - fpkg_key_hook_start) != FPKG_KEY_HOOK_QUEUE_OFF
.error "FPKG_KEY_HOOK_QUEUE_OFF does not match the mark block"
.endif

/* Replaces the helper's call to decrypt at dispatch_va. The marked read's
 * key index is in [sp+8] when the helper has saved its arguments. */
queue:
    ldr w16, [sp, #8]
    tbz w16, #MARK_BIT, .Ldecrypt
    stp x2, x3, [sp, #-0x30]!
    stp x4, x5, [sp, #0x10]
    stp x6, x30, [sp, #0x20]
    mov x15, x0
    /* Entry address: bootconfig value + 0x19a00 + 64 * entry. The low six
     * bits of the marked index are 2 * entry. */
    ldr x2, STOCK(FPKG_KEYTAB_A53_BASE_VA)
    and x16, x16, #0x3f
    add x2, x2, x16, lsl #5
    add x2, x2, #0xa00
    add x2, x2, #0x19, lsl #12
    add x0, x0, #0x48
    mov w1, #FPKG_KEYTAB_ENTRY_SIZE
    mov w3, #FPKG_KEYTAB_PASID
    mov w4, #FPKG_KEYTAB_ENGINE_SLOT
    mov w5, wzr
    mov w6, #COPY_ENGINE
    bl STOCK(COPY_CMD)
    lsr w3, w0, #5
    mov x0, x15
    ldp x1, x4, [sp]
    mov w2, wzr
    bl STOCK(TAG_CMD)
    ldrh w8, [x0, #0x12]
    add w8, w8, #1
    strh w8, [x0, #0x12]
    ldp x4, x5, [sp, #0x10]
    ldp x6, x30, [sp, #0x20]
    ldp x2, x3, [sp], #0x30
    mov w16, #(FPKG_KEYTAB_ENGINE_SLOT - 0x100)
    str w16, [sp, #8]
.Ldecrypt:
    b STOCK(DECRYPT)

.if (. - fpkg_key_hook_start) != FPKG_KEY_HOOK_WORDS * 4
.error "FPKG_KEY_HOOK_WORDS does not match the hook image"
.endif
#if FPKG_KEY_HOOK_VA + FPKG_KEY_HOOK_WORDS * 4 > 0x04e5df00
#error "the key hook must end before the runtime cave"
#endif
#if (FPKG_KEYTAB_A53_BASE_LOW & 0xffff) || (FPKG_KEYTAB_A53_BASE_HIGH & 0xffff)
#error "the base address no longer fits the mark comparison"
#endif
#if (FPKG_KEYTAB_A53_BASE_HIGH != 0x00010000) || (FPKG_KEYTAB_A53_BASE_LOW != 0x10000000)
#error "the base comparison constants are fixed in the mark block"
#endif
#if FPKG_KEYTAB_ENTRY_SIZE != 0x40 || (FPKG_KEYTAB_FIRST_ID & 0x3f) || \
    FPKG_KEYTAB_LAST_ID != FPKG_KEYTAB_FIRST_ID + 2 * (FPKG_KEYTAB_ENTRIES - 1) || \
    FPKG_KEYTAB_LAST_ID - FPKG_KEYTAB_FIRST_ID > 0x3f
#error "queue derives the entry from the low six bits of the index"
#endif
.section .note.GNU-stack,"",@progbits
