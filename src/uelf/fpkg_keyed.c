#include <errno.h>
#include <string.h>
#include "fpkg_keyed.h"
#include "fpkg-control.h"
#include "fpkg.h"
#include "utils.h"
#include "klogk.h"

enum {
    KEYTAB_GAP = FPKG_KEYTAB_OFFSET - FPKG_KEYTAB_RING_SIZE,
    KEYTAB_RANGE_SIZE = KEYTAB_GAP + FPKG_KEYTAB_ENTRIES * FPKG_KEYTAB_ENTRY_SIZE,
    KEYTAB_BUFFER_ALIGN = 0x4000,
};
_Static_assert(FPKG_KEYTAB_RING_SIZE + KEYTAB_RANGE_SIZE == 0x1a000,
               "the table must end where the next driver buffer starts");
_Static_assert(!(FPKG_KEYTAB_OFFSET % 64) && FPKG_KEYTAB_ENTRY_SIZE == 64,
               "an entry must be one cache line");
_Static_assert(!(FPKG_KEYTAB_FIRST_ID % 64) &&
               FPKG_KEYTAB_LAST_ID ==
                   FPKG_KEYTAB_FIRST_ID + 2 * (FPKG_KEYTAB_ENTRIES - 1),
               "the index range must be even and follow entry numbering");

static size_t slot_number(const struct kstuff_fpkg_keyed_slot* slot)
{
    return (size_t)(slot - shared_area.fpkg_keyed.slots);
}

uint32_t fpkg_keyed_handle(const struct kstuff_fpkg_keyed_slot* slot)
{
    return KSTUFF_FPKG_KEYED_XTS_HANDLE_0 - (uint32_t)slot_number(slot);
}

uint32_t fpkg_keyed_index(const struct kstuff_fpkg_keyed_slot* slot)
{
    return FPKG_KEYTAB_FIRST_ID + 2U * (uint32_t)slot_number(slot);
}

int fpkg_keyed_advance(struct kstuff_fpkg_keyed_slot* slot, uint64_t from,
                       uint64_t to)
{
    return __atomic_compare_exchange_n(&slot->state, &from, to, 0,
                                       __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
}

struct kstuff_fpkg_keyed_slot* fpkg_keyed_find(uint64_t td, uint64_t state)
{
    for(size_t i = 0; i < FPKG_KEYTAB_ENTRIES; i++)
    {
        struct kstuff_fpkg_keyed_slot* slot = &shared_area.fpkg_keyed.slots[i];
        if(__atomic_load_n(&slot->state, __ATOMIC_ACQUIRE) == state &&
           __atomic_load_n(&slot->td, __ATOMIC_ACQUIRE) == td)
            return slot;
    }
    return NULL;
}

struct kstuff_fpkg_keyed_slot* fpkg_keyed_of_ctx(uint64_t ctx)
{
    for(size_t i = 0; i < FPKG_KEYTAB_ENTRIES; i++)
    {
        struct kstuff_fpkg_keyed_slot* slot = &shared_area.fpkg_keyed.slots[i];
        if(__atomic_load_n(&slot->state, __ATOMIC_ACQUIRE) == FPKG_KEYED_INDEXED &&
           __atomic_load_n(&slot->ctx, __ATOMIC_ACQUIRE) == ctx)
            return slot;
    }
    return NULL;
}

uint64_t fpkg_keyed_count(void)
{
    uint64_t count = 0;
    for(size_t i = 0; i < FPKG_KEYTAB_ENTRIES; i++)
    {
        uint64_t state =
            __atomic_load_n(&shared_area.fpkg_keyed.slots[i].state,
                            __ATOMIC_ACQUIRE);
        count += state >= FPKG_KEYED_RESERVED && state <= FPKG_KEYED_QUIESCED;
    }
    return count;
}

uint64_t fpkg_keyed_no_sleep(void)
{
    return __atomic_load_n(&shared_area.fpkg_keyed.no_sleep, __ATOMIC_ACQUIRE);
}

int fpkg_keyed_supported(void)
{
    return FPKG_KEYTAB_FIRMWARE_SUPPORTED(FWVER) &&
           __atomic_load_n(&shared_area.fpkg_keyed.kdata, __ATOMIC_ACQUIRE) &&
           __atomic_load_n(&shared_area.fpkg_keyed.ready, __ATOMIC_ACQUIRE) &&
           !__atomic_load_n(&shared_area.fpkg_keyed.refused, __ATOMIC_ACQUIRE) &&
           __atomic_load_n(&shared_area.gp_probe.idx_lock, __ATOMIC_ACQUIRE);
}

int fpkg_keyed_entry_from_key(const uint8_t key[32],
                              uint8_t entry[FPKG_KEYTAB_ENTRY_SIZE])
{
    if(!key || !entry)
        return -1;
    memset(entry, 0, FPKG_KEYTAB_ENTRY_SIZE);
    for(size_t i = 0; i < 16; i++)
    {
        entry[i] = key[31 - i];
        entry[32 + i] = key[15 - i];
    }
    return 0;
}

/* Finds the table through the driver globals, so a different buffer is
 * noticed on every use. */
static uint64_t map_table(uint8_t** range)
{
    const uint64_t kdata =
        __atomic_load_n(&shared_area.fpkg_keyed.kdata, __ATOMIC_ACQUIRE);
    uint64_t buffer, bus, ring_size, pa, limit;
    uint32_t pasid;
    if(!kdata
    || copy_u64_from_kernel(&buffer, kdata + FPKG_KEYTAB_KDATA_BUFFER_VA)
    || copy_u64_from_kernel(&bus, kdata + FPKG_KEYTAB_KDATA_BUFFER_BUS)
    || copy_u64_from_kernel(&ring_size, kdata + FPKG_KEYTAB_KDATA_RING_SIZE)
    || copy_u32_from_kernel(&pasid, kdata + FPKG_KEYTAB_KDATA_PASID))
        return FPKG_KEYTAB_FAIL_GLOBALS;
    uint64_t failure = 0;
    if((buffer >> 48) != 0xffff || (buffer & (KEYTAB_BUFFER_ALIGN - 1)))
        failure |= FPKG_KEYTAB_FAIL_BUFFER;
    if(bus != FPKG_KEYTAB_A53_BASE_LOW)
        failure |= FPKG_KEYTAB_FAIL_BUS;
    if(pasid != FPKG_KEYTAB_PASID)
        failure |= FPKG_KEYTAB_FAIL_PASID;
    if(ring_size != FPKG_KEYTAB_RING_SIZE)
        failure |= FPKG_KEYTAB_FAIL_RING_SIZE;
    if(failure)
        return failure;
    if(!virt2phys(buffer + FPKG_KEYTAB_RING_SIZE, &pa, &limit)
    || limit - pa < KEYTAB_RANGE_SIZE
    || !uelf_dmem_range_valid(pa, KEYTAB_RANGE_SIZE))
        return FPKG_KEYTAB_FAIL_MAP;
    *range = (uint8_t*)DMEM + pa;
    return 0;
}

static int is_zero(const uint8_t* p, size_t size)
{
    uint8_t any = 0;
    for(size_t i = 0; i < size; i++)
        any |= p[i];
    return !any;
}

static uint8_t* table_entry(uint8_t* range, size_t i)
{
    return range + KEYTAB_GAP + i * FPKG_KEYTAB_ENTRY_SIZE;
}

/* The engine reads the entry by DMA as soon as the index is out, so it must
 * have left the cache before the index reaches the kernel. */
static void write_entry(uint8_t* to, const uint8_t entry[FPKG_KEYTAB_ENTRY_SIZE])
{
    memcpy(to, entry, FPKG_KEYTAB_ENTRY_SIZE);
    asm volatile("clflush (%0)\n\tmfence" :: "r"(to) : "memory");
}

static void refuse(uint64_t failure)
{
    if(!__atomic_fetch_or(&shared_area.fpkg_keyed.refused, failure,
                          __ATOMIC_ACQ_REL))
        KLOGK(KLOGK_URGENT,
              "P2 keyed table check failed 0x%lx; encrypted FPKGs off until reboot",
              failure);
}

static void wipe_slot(struct kstuff_fpkg_keyed_slot* slot)
{
    static const uint8_t zeros[FPKG_KEYTAB_ENTRY_SIZE];
    uint8_t* range = NULL;
    if(map_table(&range))
    {
        refuse(FPKG_KEYTAB_FAIL_MAP);
    }
    else
        write_entry(table_entry(range, slot_number(slot)), zeros);
    memset(slot->entry, 0, sizeof(slot->entry));
    __atomic_store_n(&slot->ctx, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&slot->td, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&slot->state, FPKG_KEYED_FREE, __ATOMIC_RELEASE);
}

static void finish_slot(struct kstuff_fpkg_keyed_slot* slot, int keep)
{
    if(keep)
    {
        __atomic_store_n(&slot->td, 0, __ATOMIC_RELEASE);
        return;
    }
    wipe_slot(slot);
}

int fpkg_keyed_reserve(uint64_t td, const uint8_t entry[FPKG_KEYTAB_ENTRY_SIZE],
                       struct kstuff_fpkg_keyed_slot** out)
{
    if(out)
        *out = NULL;
    if(!fpkg_keyed_supported())
        return ENXIO;
    if(!fpkg_p2_keyed_indices_ready())
    {
        KLOGK(KLOGK_URGENT, "P2 keyed index range is not reserved yet");
        return ENXIO;
    }
    uint8_t* range = NULL;
    uint64_t failure = map_table(&range);
    if(failure)
    {
        refuse(failure);
        return ENXIO;
    }
    if(!is_zero(range, KEYTAB_GAP))
    {
        refuse(FPKG_KEYTAB_FAIL_FOREIGN);
        return ENXIO;
    }
    for(size_t i = 0; i < FPKG_KEYTAB_ENTRIES; i++)
    {
        struct kstuff_fpkg_keyed_slot* slot = &shared_area.fpkg_keyed.slots[i];
        uint8_t* cell = table_entry(range, i);
        uint64_t state = __atomic_load_n(&slot->state, __ATOMIC_ACQUIRE);
        if(state == FPKG_KEYED_FREE)
        {
            uint64_t expected = FPKG_KEYED_FREE;
            if(!__atomic_compare_exchange_n(&slot->state, &expected,
                                            FPKG_KEYED_RESERVED, 0,
                                            __ATOMIC_ACQ_REL,
                                            __ATOMIC_ACQUIRE))
                continue;
            if(!is_zero(cell, FPKG_KEYTAB_ENTRY_SIZE))
            {
                __atomic_store_n(&slot->state, FPKG_KEYED_FREE,
                                 __ATOMIC_RELEASE);
                refuse(FPKG_KEYTAB_FAIL_FOREIGN);
                return ENXIO;
            }
            memcpy(slot->entry, entry, FPKG_KEYTAB_ENTRY_SIZE);
            write_entry(cell, entry);
            __atomic_store_n(&slot->ctx, 0, __ATOMIC_RELEASE);
            __atomic_store_n(&slot->td, td, __ATOMIC_RELEASE);
            if(out)
                *out = slot;
            KLOGK(KLOGK_ROUTINE, "P2 keyed reserve slot=%lu td=%lx",
                  (unsigned long)i, td);
            return 0;
        }
        if(memcmp(cell, slot->entry, FPKG_KEYTAB_ENTRY_SIZE))
        {
            refuse(FPKG_KEYTAB_FAIL_FOREIGN);
            return ENXIO;
        }
    }
    return ENOSPC;
}

void fpkg_keyed_finish_mount(uint64_t td, int failed)
{
    int unsafe = 0;
    for(size_t i = 0; i < FPKG_KEYTAB_ENTRIES; i++)
    {
        struct kstuff_fpkg_keyed_slot* slot = &shared_area.fpkg_keyed.slots[i];
        if(__atomic_load_n(&slot->state, __ATOMIC_ACQUIRE) == FPKG_KEYED_FREE ||
           __atomic_load_n(&slot->td, __ATOMIC_ACQUIRE) != td)
            continue;
        uint64_t state = __atomic_load_n(&slot->state, __ATOMIC_ACQUIRE);
        if(state == FPKG_KEYED_INDEXED && !failed)
        {
            finish_slot(slot, 1);
            continue;
        }
        if(state >= FPKG_KEYED_RESERVED)
            unsafe = 1;
        finish_slot(slot, 0);
    }
    if(unsafe && __atomic_exchange_n(&shared_area.fpkg_keyed.no_sleep, 1,
                                     __ATOMIC_ACQ_REL) == 0)
        KLOGK(KLOGK_URGENT,
              "P2 keyed mount did not complete cleanly; rest mode is off until reboot");
}

void fpkg_keyed_quiesce(uint64_t ctx, uint64_t td)
{
    if(!ctx)
        return;
    for(size_t i = 0; i < FPKG_KEYTAB_ENTRIES; i++)
    {
        struct kstuff_fpkg_keyed_slot* slot = &shared_area.fpkg_keyed.slots[i];
        uint64_t expected = FPKG_KEYED_INDEXED;
        if(__atomic_load_n(&slot->ctx, __ATOMIC_ACQUIRE) != ctx)
            continue;
        if(__atomic_compare_exchange_n(&slot->state, &expected,
                                       FPKG_KEYED_QUIESCED, 0,
                                       __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        {
            __atomic_store_n(&slot->td, td, __ATOMIC_RELEASE);
            return;
        }
    }
}

void fpkg_keyed_finish_syscall(uint64_t td)
{
    for(size_t i = 0; i < FPKG_KEYTAB_ENTRIES; i++)
    {
        struct kstuff_fpkg_keyed_slot* slot = &shared_area.fpkg_keyed.slots[i];
        if(__atomic_load_n(&slot->state, __ATOMIC_ACQUIRE) == FPKG_KEYED_QUIESCED &&
           __atomic_load_n(&slot->td, __ATOMIC_ACQUIRE) == td)
            wipe_slot(slot);
    }
}

void fpkg_keyed_reset_transient(void)
{
    for(size_t i = 0; i < FPKG_KEYTAB_ENTRIES; i++)
    {
        struct kstuff_fpkg_keyed_slot* slot = &shared_area.fpkg_keyed.slots[i];
        uint64_t state = __atomic_load_n(&slot->state, __ATOMIC_ACQUIRE);
        if(state >= FPKG_KEYED_RESERVED && state <= FPKG_KEYED_INDEXING)
            wipe_slot(slot);
    }
}

int fpkg_keyed_restore_table(void)
{
    uint8_t* range = NULL;
    uint64_t failure = map_table(&range);
    if(failure)
    {
        refuse(failure);
        return EIO;
    }
    if(!is_zero(range, KEYTAB_GAP))
    {
        refuse(FPKG_KEYTAB_FAIL_FOREIGN);
        return EIO;
    }
    for(size_t i = 0; i < FPKG_KEYTAB_ENTRIES; i++)
    {
        struct kstuff_fpkg_keyed_slot* slot = &shared_area.fpkg_keyed.slots[i];
        uint8_t* cell = table_entry(range, i);
        uint64_t state = __atomic_load_n(&slot->state, __ATOMIC_ACQUIRE);
        if(state == FPKG_KEYED_FREE)
        {
            if(!is_zero(cell, FPKG_KEYTAB_ENTRY_SIZE))
            {
                refuse(FPKG_KEYTAB_FAIL_FOREIGN);
                return EIO;
            }
            continue;
        }
        write_entry(cell, slot->entry);
    }
    return 0;
}
