# Native encrypted FPKG mount via A53 key hook

## Goal

Mount an encrypted retail FPKG (`PPSA31246`, FW 14.23 live-tested) from its original
ciphertext on disk. The same mapping covers the retail 14.00, 14.10, 14.20, 14.22,
14.40 and 14.42 profiles in this branch. The pipeline stays the stock one: A53 reads
the NVMe blocks, decrypts them with AES-XTS and feeds the ZCN decompressor. kstuff
only provides the package key to the A53 engine and routes the synthetic XTS/CMAC
indices it already uses for plaintext debug packages.

Nothing is converted to plaintext on disk, no package is repacked and no SBL/KMS
raw-key command is used.

## Verified platform facts (14.23 primary, 14.00-14.42 shared mapping)

All addresses below were checked against `a53_1423.elf` and `kernel_1423.elf`.
The A53 hook addresses, stock guard words and BootConfig field are identical in the
available images: `a53_1400.elf` (14.00/14.10), `a53_1423.elf` (14.20/14.22/14.23)
and `a53_1440.elf` (14.40/14.42). The kernel `a53io` globals
(`kdata+0x18b0ae0..0x18b0af0`, `kdata+0x18b16d8`) were checked against `kernel_1410`,
`kernel_1422`, `kernel_1423`, `kernel_1440` and `kernel_1442`; 14.00 and 14.20 use our
derived mapping from their adjacent 14.10 and 14.22/14.23 kernels in the same 14.xx
data layout (no local kernel ELF for those two). Runtime guards still validate the
mapping: the install preflight checks the A53 stock words and BootConfig words before
writing, and `map_table` checks the live buffer, bus, ring size and PASID before any
keyed mount.

| Profile | Kernel `a53io` mapping | A53 image checked |
|---------|------------------------|-------------------|
| 14.00 | derived from 14.10 (same 14.xx layout) | `a53_1400.elf` (shared 14.00/14.10) |
| 14.10 | checked on `kernel_1410.elf` | `a53_1400.elf` (shared 14.00/14.10) |
| 14.20 | derived from 14.22/14.23 (same 14.xx layout) | `a53_1423.elf` (14.20-14.23 placement) |
| 14.22 | checked on `kernel_1422.elf` | `a53_1423.elf` (14.20-14.23 placement) |
| 14.23 | checked on `kernel_1423.elf`, live-tested | `a53_1423.elf` (14.20-14.23 placement) |
| 14.40 | checked on `kernel_1440.elf` | `a53_1440.elf` |
| 14.42 | checked on `kernel_1442.elf` | `a53_1440.elf` |

### A53

- Runtime cave: `0x04e5df00` (19 words); its word 10 (`0x04e5df28`) branches to the
  read helper `0x04e5b960` for every read.
- Plaintext cave: `0x04e5df50`.
- Free tail before the runtime cave: `0x04e5dd08..0x04e5df00` (200 bytes).
- Read helper entry stack arguments (S = caller stack pointer):
  - `[S+0x18]`: AES key index, passed to `decrypt` (`0x04e57aa4`) as `w27`, then to
    the AES descriptor builder `0x04e2b124` as `w7`. The builder computes the key
    offset as `0x2000 + w7 * 32`.
  - `[S+0x20]`: CMAC index, passed as `w11` to `sha_authenticate` (`0x04e58ac8`).
    `0x7fe` means "do not verify".
  - `[S+0x40]`: first 4 KiB sub-block of the 64 KiB chunk (0..15).
- Helper calls `decrypt` at `0x04e5baf0` (`bl 0x04e57aa4`).
- AES descriptor built by `0x04e2b124` turns `w7` into `0x2000 + (w7 << 5)`. Passing
  `slot - 0x100` therefore addresses raw key slot `slot * 32`.
- Key copy command builder: `0x04e2b0b8` (`(ctx, size, source_bus, flags, slot,
  offset, engine)`), ring writer `0x04e2b628`.
- Tag writer: `0x04e566e4` (`(ctx, base, queue, ring_index, tag)`).
- Stock guard words (11) in `fpkg_key_stock` match this image exactly:
  `0x04e5b9c0`, `0x04e57ae4`, `0x04e57aec`, `0x04e57cf4`, `0x04e2b168`,
  `0x04e2b0dc`, `0x04e2b0ec`, `0x04e2b114`, `0x04e566e4`, `0x04e566e8`,
  `0x04e56700`.

### Kernel a53io layout

- `a53io_ariel_initialize_bootconfiguration` (`0xffffffff80bc7020`) and
  `initialize_mp4_buf` (`0xffffffff80bc7810`) allocate one contiguous block of
  `0x1c000` bytes (0x4000 aligned).
- `kdata+0x18b0ae0`: kernel VA of the block.
- `kdata+0x18b0ae8`: bus address of the block.
- `kdata+0x18b0af0`: `ring_size = 0x199c0`.
- `kdata+0x18b16d8`: PASID.
- Sub-buffers start at `+0x1a000`, `+0x1af00`, `+0x1b000`, so `0x199c0..0x1a000`
  is unused (0x640 bytes).
- Key table: `buffer+0x19a00..buffer+0x1a000` (24 entries of 64 bytes), preceded by
  a 64-byte zero gap at `0x199c0..0x19a00`.
- A53 BootConfig at `0x04e28000`; field `+0x8` (`0x04e28008`) is written by the
  kernel as `(pasid << 48) | (bus & 0xffffffffffff)`. Expected value:
  `0x0001000010000000` (PASID 1, bus `0x10000000`). It is runtime state, so the
  static dump shows zero.

### Kernel package key lifecycle

- `setup_a53io_pkg_keys` (`0xffffffff8057f080`):
  - XTS getter `0xffffffff80dbec00` stores its result in a stack local;
  - CMAC getter `0xffffffff80dbed60` writes `ctx+0x3c`;
  - then `ctx+0x38` receives the XTS index.
- `cleanup_a53io_pkg_keys` (`0xffffffff80573de0`):
  - locks `ctx+0xc0` (`ppfs_gc` sx) at `0x80573e4a` (return `+0x7f`);
  - CMAC put `0x80dbee50` at `0x80573efb` (`+0x12b`);
  - XTS put `0x80dbecf0` at `0x80573f2b` (`+0x15b`);
  - locks the ctx mutex `ctx+0x188` at `0x80573f67` (return `+0x19c`).
- Both put helpers call SBL command `0x102` (ClearKeyId) first and return an error
  before touching the index bitmap when the key is absent. An index pair that was
  reserved by kstuff but never bound in KMS therefore stays reserved after a stock
  put.
- `ppfs_gc` sx locks: `kdata+0x27afe10`, stride `0x28`, three of them.

### Existing kstuff pieces reused

- Mount staging v8 already snapshots the FIH, the outer superblock and the embedded
  CNT header (content id at CNT+0x40).
- `verifyImage` emulation already derives `ek`/`sk` with `pfs_derive_native_keys()`.
- The native outer read path (fake key handles + CPU ICV decrypt hook) stays as
  fallback when the key hook is not available.
- The alias-1423 worker resolves a 74-record plan, preflights every non-cave word
  before writing, syncs the instruction cache at the cave boundary, at record 64 and
  at the end, and supports repeated runs without re-racing L2 aliases.

## Design

### Key table

- 24 entries of 64 bytes at `buffer+0x19a00`.
- Entry `i` maps to AES index pair `0x1c0 + 2*i` (even index used, odd unused).
- Entry layout: `entry[0..15] = ek[31..16]`, `entry[32..47] = ek[15..0]`, rest zero.
  This fills engine key slots 14 and 15 (32 bytes each) when copied to raw offset
  `14*32`.
- The whole 48-bit index range `0x1c0..0x1ef` (one qword, index 7 of the `kms`
  bitmap) is removed from the native allocator together with the existing synthetic
  bits `0xfe..0x100`, and never returned to it. Slot reuse is internal to kstuff.
- UELF writes an entry with a store followed by `clflush` + `mfence` before the
  index can be handed to the kernel.

### A53 key hook (own implementation)

- Located at `0x04e5dd08`, 200 bytes, before the runtime cave.
- `mark` replaces the branch at runtime-cave word 10:
  - if `[S+0x20] == 0xfe` and `[S+0x18]` is in `0x1c0..0x1ee` (even):
    - check BootConfig `0x04e28008 == 0x0001000010000000`;
    - set bit 11 in `[S+0x18]` (marks the read) and write `0x7fe` to `[S+0x20]`;
  - branch to the read helper.
- `queue` replaces the `bl decrypt` at `0x04e5baf0`:
  - if bit 11 of `[sp+8]` is clear, branch to `decrypt`;
  - else compute the table entry address from `BootConfig` + `0x19a00` + low six
    bits of the index shifted by 5, copy 64 bytes into engine slot 14 through
    `0x04e2b0b8`, tag the ring entry through `0x04e566e4`, increment the helper
    command counter, set the key argument to `14 - 0x100` and branch to `decrypt`.
- Our implementation is a fresh assembly file with explicit register preservation;
  only comments/headers describe the interface.

### Install

Two runs of the existing alias-1423 worker:

1. Normal FPKG patch (existing 74-record plan).
2. Key hook plan:
   - non-cave checks: 11 stock guard words + the two BootConfig base words
     (`0x04e28008 = 0x10000000`, `0x04e2800c = 0x00010000`);
   - cave region (`records 2..60`): first 50 records write the hook image words at
     `0x04e5dd08`, remaining records repeat image word 0;
   - record 63 writes the queue branch at `dispatch_va` (after the worker's cave
     sync at 61), worker syncs again at 64;
   - record 73 writes the mark branch at runtime-cave word 10; final worker sync.
- If the preflight of guard/base words fails, nothing has been written: the run is
  reported as an ordinary failure and encrypted FPKGs stay on the fallback path.
- Any failure after the hook could have been written is critical and requires a
  reboot.
- A `present` variant (queue hook already installed) runs only a verification plan.
- Only FW 14.23 retail enables the key hook for now.

### Kernel side

- `core_main` publishes `kdata_base` into `shared_area.fpkg_keyed.kdata` on 14.23
  retail.
- The FPKG manager sets `KSTUFF_FPKG_READY_KEYED` in `PATCH_READY` when the key hook
  run verified.
- The UELF control handler accepts that flag, stores `shared_area.fpkg_keyed.ready`,
  and returns `EBUSY` while a keyed package is in use if readiness is withdrawn.

### UELF keyed lifecycle

Simplified state machine (no per-slot bitmap ownership, no GC lock poisoning):

- states: `FREE -> RESERVED -> VERIFIED -> INDEXING -> INDEXED`.
- `verifyImage` emulation:
  - if the package is plaintext: existing path;
  - else derive keys;
  - if keyed support is ready: build entry, reserve a free slot, return keyed XTS
    handle (`0xffffffe0 - slot`) and synthetic CMAC handle; do **not** register fake
    keys, do **not** arm the CPU outer hook;
  - else fall back to the existing native fake-key + CPU outer path.
- key index hooks:
  - XTS getter: verify handles, write the slot index (`0x1c0 + 2*slot`) into
    `[rbp-0x24]`, state `VERIFIED -> INDEXING`;
  - CMAC getter: write `0xfe` to `ctx+0x3c`, bind `slot->ctx`, state
    `INDEXING -> INDEXED`.
- unmount: `ClearKey` emulation stays inert for the keyed slot; existing cleanup
  mutex interception runs as for plaintext; when the cleanup handshake completes,
  wipe the entry and free the slot.
- failed mount: our existing mount wrapper reports the `sceFsMountPprPkg` result
  through control mode 0 after the syscall returns, i.e. after
  `cleanup_a53io_pkg_keys` has already run. On failure every slot owned by that
  thread is wiped and freed, and `no_sleep` is set until reboot. No `ppfs_gc` lock
  poisoning is needed.
- rest mode: while a keyed package is mounted or after a failed keyed mount,
  `QUERY_ACTIVE` reports the `NO_SLEEP` bit and the manager refuses rest mode with
  a notification. Keyed resume support is out of scope for this phase.

## Commit plan

Each numbered point is one commit.

1. `docs(fpkg): add keyed mount implementation plan`
2. `feat(fpkg): add keyed mount layout and shared state`
   - `include/fpkg-keytab.h`, shared area struct and size bump, control constants
     and handle helpers.
3. `feat(fpkg): report worker stop details for repeated installs`
   - `run_bootstrap` transport callback, stopped result, second run guard in
     `fpkg_bootstrap_record_success`, backend plumbing.
4. `feat(fpkg): add A53 key hook image`
   - `fpkg_key_hook.S/.h`, embed object, Makefile rule, 200-byte size assert.
5. `feat(fpkg): install A53 key hook after the base patch`
   - records, two-run flow, `SUCCESS_KEYED`, manager verification flag and
     `READY_KEYED`.
6. `feat(fpkg): publish kdata and accept keyed readiness`
   - `core_main` kdata publish, UELF control readiness, `fpkg_keyed.ready`.
7. `feat(uelf): add keyed key table and slot manager`
   - `fpkg_keyed.c/.h`, table checks/entry writes, permanent bitmap reservation over
     `0x1c0..0x1ef`.
8. `feat(uelf): mount keyed FPKGs through the A53 key hook`
   - `verifyImage`, index hooks, ClearKey/cleanup integration, outer-hook guard.
9. `feat(uelf): block rest mode while keyed mounts exist`
   - active count / `NO_SLEEP` reporting, manager rest-mode check.
10. `docs(fpkg): update keyed mount status and live checklist`
    - verification notes and live preflight steps.

## Implementation status

All ten points are implemented as separate local commits on `main`.

Offline checks completed:

- `kstuff.elf` and `uelf.bin` build with the SDK toolchain.
- `build/fpkg/fpkg_key_hook.bin` is exactly 200 bytes.
- Hook disassembly: `mark` at `0x04e5dd08` is 18 words ending in the helper
  branch; `queue` starts at `0x04e5dd50` (offset `0x48`) and is 32 words ending
  in the decrypt branch. The BootConfig load points at `0x04e28008`, the copy
  source arithmetic resolves to `base + 0x19a00 + 64 * entry`, and the slots and
  flags match the engine layout.
- `shared_area_layout` is 17744 bytes under the default 14.x configuration
  (limit 24576); the keyed state is 2144 bytes with 24 slots of 88 bytes.
- `uelf.bin` is 173632 bytes, well inside the UELF shared-area limit.
- The alias worker preflight/sync order matches the key plan: hook image words in
  the cave range are written and synchronized at record 61; the queue branch at
  record 63 is synchronized at record 64; the mark branch at record 73 is
  synchronized by the final barrier.
- The bit range `0x1c0..0x1ef` is cleared from the `kms` bitmap together with the
  existing synthetic bits and kept out of the native allocator for the boot.

Known limitations of this phase:

- Rest mode is refused for the rest of the boot after a failed keyed mount.
  A mounted keyed package now has resume-shadow support and its key-table entries
  are restored on readiness after wake; a keyed package with an unverified A53
  hook fails closed and latches a critical reboot state. Live S3 wake testing is
  still required before treating rest mode as validated.
- Retail 14.00, 14.10, 14.20, 14.22, 14.23, 14.40 and 14.42 profiles enable the key hook. The install preflight still verifies every stock guard word on the live console before writing, and the runtime table check validates the live kernel globals, so a mismatching firmware stops safely.
- The CNT KEYS entry (id 0x0010) verifier for the default debug passcode is
  read and checked before key derivation; a package built with a different
  passcode is rejected cleanly.
- If the runtime BootConfig value at `0x04e28008` differs from
  `0x0001000010000000`, the key hook preflight stops before any write and the
  previous native path remains active.

## Live verification (only with explicit approval)

Preflight reads before loading any new payload:

1. Read `0x04e28008` (A53 BootConfig, if reachable through the existing transport)
   and expect `0x0001000010000000`.
2. Read `kdata+0x18b0ae8` (expect `0x10000000`), `kdata+0x18b16d8` (expect `1`) and
   `kdata+0x18b0af0` (expect `0x199c0`).
3. Confirm no critical notification and no unexpected A53 worker errors.

Staged test (one console session, explicit approval):

1. Load kstuff; check the log for:
   - normal patch verified;
   - `A53 key hook for encrypted FPKGs verified`;
   - absence of `A53 key hook not installed` and `CRITICAL FPKG`.
2. Launch/mount `PPSA31246`; check for `P2 keyed reserve ...`, `P2 verify keyed
   handle=...`, and the absence of the ZCN/Naps error.
3. Confirm the inner image reads complete and the game reaches the next boot
   stage.
4. Do not delete or alter the source FPKG; no destructive test without explicit
   approval.
5. If the mount fails, capture the full klog before rebooting. A failed keyed
   mount sets the no-sleep flag for that boot.
