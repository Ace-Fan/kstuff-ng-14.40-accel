#pragma once
#include <stdint.h>
#include "shared_area.h"
#include "fpkg-keytab.h"

/*
 * Life of an encrypted package's slot. Every state but FREE owns the table
 * entry of the same number. The AES index pair is permanently reserved for
 * the keyed range, so no per-slot bitmap ownership is needed.
 */
enum {
    FPKG_KEYED_FREE,
    /* Table entry written; the kernel knows nothing of the package yet. */
    FPKG_KEYED_RESERVED,
    /* verifyImage returned the slot's keyed handle. */
    FPKG_KEYED_VERIFIED,
    /* The XTS getter returned the index; setup has not stored it yet. */
    FPKG_KEYED_INDEXING,
    /* The a53io ctx holds the index: reads can use the entry at any time. */
    FPKG_KEYED_INDEXED,
    /* cleanup_a53io_pkg_keys took the index away; the unmount syscall still runs. */
    FPKG_KEYED_QUIESCED,
};

/* kstuff_fpkg_keyed.refused */
enum {
    FPKG_KEYTAB_FAIL_GLOBALS = 1 << 0,   /* a buffer global was unreadable */
    FPKG_KEYTAB_FAIL_BUFFER = 1 << 1,    /* not a kernel pointer or misaligned */
    FPKG_KEYTAB_FAIL_BUS = 1 << 2,
    FPKG_KEYTAB_FAIL_PASID = 1 << 3,
    FPKG_KEYTAB_FAIL_MAP = 1 << 4,       /* no DMEM translation */
    FPKG_KEYTAB_FAIL_FOREIGN = 1 << 5,   /* bytes kstuff did not write */
    FPKG_KEYTAB_FAIL_RING_SIZE = 1 << 6, /* ring no longer ends at the table gap */
    FPKG_KEYTAB_FAIL_INDEX = 1 << 7,     /* index pair range not reserved */
};

/* Whether BEGIN/verifyImage may use the keyed path at all. */
int fpkg_keyed_supported(void);
/* Mounts whose handles the kernel holds. */
uint64_t fpkg_keyed_count(void);
/* Set when a failed keyed mount left callbacks behind; rest mode stays off. */
uint64_t fpkg_keyed_no_sleep(void);

int fpkg_keyed_reserve(uint64_t td, const uint8_t entry[FPKG_KEYTAB_ENTRY_SIZE],
                       struct kstuff_fpkg_keyed_slot** out);
struct kstuff_fpkg_keyed_slot* fpkg_keyed_find(uint64_t td, uint64_t state);
struct kstuff_fpkg_keyed_slot* fpkg_keyed_of_ctx(uint64_t ctx);
int fpkg_keyed_advance(struct kstuff_fpkg_keyed_slot* slot, uint64_t from,
                       uint64_t to);
uint32_t fpkg_keyed_handle(const struct kstuff_fpkg_keyed_slot* slot);
uint32_t fpkg_keyed_index(const struct kstuff_fpkg_keyed_slot* slot);
int fpkg_keyed_entry_from_key(const uint8_t key[32],
                              uint8_t entry[FPKG_KEYTAB_ENTRY_SIZE]);

/* ShellCore's mount call returned: keeps a mounted package, releases the rest. */
void fpkg_keyed_finish_mount(uint64_t td, int failed);
/* cleanup_a53io_pkg_keys took the index out of the ctx. */
void fpkg_keyed_quiesce(uint64_t ctx, uint64_t td);
/* The thread's unmount syscall is over: wipe slots quiesced by that thread. */
void fpkg_keyed_finish_syscall(uint64_t td);
/* Drops mounts still in progress; mounted slots stay. */
void fpkg_keyed_reset_transient(void);

/* fpkg.c: ensure the keyed index range is out of the native bitmap. */
int fpkg_p2_keyed_indices_ready(void);

/* Rewrite every in-use slot entry (used after rest mode/readiness cycles). */
int fpkg_keyed_restore_table(void);
