BITS 64
default rel

; Diagnostic-only ShellCore wrappers for the PS5 add-on mount path (14.23).
; They log through the existing FPKG control syscall (mode TRACE) so the
; addresses/statuses end up in the klog/kstuff P3 log without needing any
; user pointers or temporary allocations in ShellCore.

%define FPKG_CONTROL_MAGIC      0x505052504C41494E
%define FPKG_CONTROL_SYSCALL    0x700000027
%define FPKG_CONTROL_TRACE      10

%define SYSCALL_TARGET_PTR      0x4C43535953525050
%define DISPATCH_ORIG_PTR       0x1122334455667791
%define MOUNT_ORIG_PTR          0x1122334455667792
%define PKG_ORIG_PTR            0x1122334455667793
%define DISPATCH_ENTRY_MARKER   0x1122334455667781
%define MOUNT_ENTRY_MARKER      0x1122334455667782
%define PKG_ENTRY_MARKER        0x1122334455667783

; Trace values used (arg0/stage >= 10 is logged by control_fpkg_plaintext_request):
;   20 AppContent dispatcher entry (value = command id in rcx at 0x17a0)
;   21 AppContent dispatcher return (value = return status)
;   22 MountAddcont entry (value = first argument)
;   23 MountAddcont return (value = return status)
;   24 AddcontMountPkg entry (value = r9d)
;   25 AddcontMountPkg return (value = return status)
%define STAGE_DISPATCH_IN       20
%define STAGE_DISPATCH_OUT      21
%define STAGE_MOUNT_IN          22
%define STAGE_MOUNT_OUT         23
%define STAGE_PKG_IN            24
%define STAGE_PKG_OUT           25

fpkg_control_diag:
    sub rsp, 8
    xor ecx, ecx
    mov rdi, FPKG_CONTROL_MAGIC
    mov rax, FPKG_CONTROL_SYSCALL
    mov r11, SYSCALL_TARGET_PTR
    call r11
    add rsp, 8
    ret

; Save the caller's return address in a per-hook slot, log the entry, restore
; the argument registers, replace the return address with the return stub and
; enter the trampoline that replays the original prologue.
%macro DIAG_HOOK_ENTRY 5
    dq %4
%1_entry:
    push rdi
    push rsi
    push rdx
    push rcx
    push r8
    push r9
    mov rax, [rsp + 48]
    mov [%1_saved_ret], rax
    mov r8d, %3
    mov esi, FPKG_CONTROL_TRACE
    mov edx, %2
    xor r9d, r9d
    sub rsp, 8
    call fpkg_control_diag
    add rsp, 8
    pop r9
    pop r8
    pop rcx
    pop rdx
    pop rsi
    pop rdi
    lea rax, [%1_return]
    mov [rsp], rax
    jmp %1_tramp

%1_return:
    push rax
    mov r8, [rsp]
    mov esi, FPKG_CONTROL_TRACE
    mov edx, %5
    xor r9d, r9d
    sub rsp, 8
    call fpkg_control_diag
    add rsp, 8
    pop rax
    mov r11, [%1_saved_ret]
    jmp r11

%1_saved_ret: dq 0
%endmacro

; AppContent command dispatcher adapter (original vtable entry 0x17a0):
; first 16 bytes replayed in dispatch_tramp, jump back to +16.
DIAG_HOOK_ENTRY dispatch, STAGE_DISPATCH_IN, ecx, DISPATCH_ENTRY_MARKER, STAGE_DISPATCH_OUT
dispatch_tramp:
    mov rax, r9
    mov r9d, dword [rsp + 8]
    mov rdi, rsi
    mov esi, edx
    mov rdx, rcx
    mov r11, [dispatch_orig_ptr]
    jmp r11
dispatch_orig_ptr: dq DISPATCH_ORIG_PTR

; sceProcessStarter::MountAddcont (0x8040f0): first 12 bytes are the
; push rbp/mov rbp/push r15..r12 prologue; jump back to +12.
DIAG_HOOK_ENTRY mount, STAGE_MOUNT_IN, edi, MOUNT_ENTRY_MARKER, STAGE_MOUNT_OUT
mount_tramp:
    push rbp
    mov rbp, rsp
    push r15
    push r14
    push r13
    push r12
    mov r11, [mount_orig_ptr]
    jmp r11
mount_orig_ptr: dq MOUNT_ORIG_PTR

; sceProcessStarter::AddcontMountPkg (0x822d60): same 12-byte prologue.
DIAG_HOOK_ENTRY pkg, STAGE_PKG_IN, r9d, PKG_ENTRY_MARKER, STAGE_PKG_OUT
pkg_tramp:
    push rbp
    mov rbp, rsp
    push r15
    push r14
    push r13
    push r12
    mov r11, [pkg_orig_ptr]
    jmp r11
pkg_orig_ptr: dq PKG_ORIG_PTR
