#ifndef KSTUFF_FPKG_KEYTAB_H
#define KSTUFF_FPKG_KEYTAB_H

/* Key table for encrypted FPKGs, shared by the kernel side, the installer and
 * the A53 hook. Plain numbers so C, yasm and AArch64 assembly all agree. */

/* Unused tail of the a53io ring allocation, immediately before the next
 * sub-buffer at buffer+0x1a000. The ring itself ends at 0x199c0. */
#define FPKG_KEYTAB_OFFSET          0x19a00
#define FPKG_KEYTAB_ENTRY_SIZE      0x40
#define FPKG_KEYTAB_ENTRIES         24

/* Entry i belongs to AES index FIRST_ID + 2*i; the odd index is unused because
 * the kernel allocates and frees index pairs. */
#define FPKG_KEYTAB_FIRST_ID        0x1c0
#define FPKG_KEYTAB_LAST_ID         0x1ee
#define FPKG_KEYTAB_CMAC_ID         0xfe

/* Only the firmware whose A53 image and kernel layout were checked here. */
#define FPKG_KEYTAB_FIRMWARE_SUPPORTED(fw) ((fw) == 0x1423)

/* Kernel data globals of the a53io buffer (same offsets on the supported
 * kernels), and the A53 view of the buffer. */
#define FPKG_KEYTAB_KDATA_BUFFER_VA  0x18b0ae0
#define FPKG_KEYTAB_KDATA_BUFFER_BUS 0x18b0ae8
#define FPKG_KEYTAB_KDATA_RING_SIZE  0x18b0af0
#define FPKG_KEYTAB_KDATA_PASID      0x18b16d8

#define FPKG_KEYTAB_RING_SIZE        0x199c0
#define FPKG_KEYTAB_A53_BASE_VA      0x04e28008
#define FPKG_KEYTAB_A53_BASE_LOW     0x10000000
#define FPKG_KEYTAB_A53_BASE_HIGH    0x00010000
#define FPKG_KEYTAB_PASID            1

/* Ordinary engine key slots 14 and 15 hold one XTS key while a read runs. */
#define FPKG_KEYTAB_ENGINE_SLOT      14

#endif
