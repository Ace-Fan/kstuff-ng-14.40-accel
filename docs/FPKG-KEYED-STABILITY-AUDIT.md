# FPKG keyed mount stability audit — 31 Dec 2026

Scope: static audit of the 14.23 retail keyed FPKG implementation and the
baseline modifications still present in this branch. No console interaction is
implied by this document.

Live evidence so far (retail 14.23, PPSA31246):

- A53 key hook installed and verified (`index=74 verified=74`).
- Three keyed mounts on the same boot (`verify keyed handle=0xffffffe0 slot=0`),
  clear/cleanup completed each time, no kernel panic and no `CRITICAL FPKG`.
- Host rest-mode attempt was denied by the current NO_SLEEP policy; the console
  stayed alive on the network, but the TV lost HDMI output until a reboot.

## Priority summary

| ID | Severity | Area | Finding |
|---|---|---|---|
| A1 | High | Rest mode | NO_SLEEP blocks resume too; keyed resume/shadow not implemented |
| A2 | High | Rest mode | Key table entries are never restored after S3/resume |
| A9 | High | Baseline regression surface | Experimental KMBP ioctl hijack remains active globally |
| A3 | Medium-High | Readiness | `refused` is cleared on every readiness disable |
| A4 | Medium | Cleanup | Key entry is wiped during cleanup trap, before syscall exit |
| A5 | Medium | Concurrency | Slot reserve is not claimed atomically |
| A6 | Medium | Readiness | Mounted keyed package + unverified key hook has no explicit failure policy |
| A7 | Medium | Correctness | CNT passcode verifier is not checked |
| A8 | Medium | Integrity | CMAC is skipped for keyed reads |
| A10 | Low-Medium | Lifecycle | Transient slot reset path is unreachable |
| A11 | Low | Resume | A53 hook reinstall and BootConfig timing on wake not tested |
| A12 | Low | Portability | Firmware and kernel offsets are hardcoded to 14.23 retail |

---

## A1. Rest mode policy and keyed resume path

### Current behaviour

- `control_fpkg_plaintext_request()` (`QUERY_ACTIVE`) reports
  `KSTUFF_FPKG_ACTIVE_NO_SLEEP` whenever `fpkg_keyed_count()` is nonzero or
  `fpkg_keyed_no_sleep()` is set (`src/uelf/fpkg.c`).
- `prepare_suspend_contexts()` refuses `FPKG_SUSPEND_PREPARE` when that bit is
  set (`src/fpkg/fpkg_manager.c`).
- The same NO_SLEEP check exists on the shared path in
  `poll_power_gate_request()` for every power request, including
  `FPKG_RESUME_REQUEST`. After a denied suspend this also denies the following
  resume request, leaving the shell/TV in a half-transition state.
- `fpkg_manager_suspend()` (publish readiness off, A53 transport shutdown) runs
  at the start of `prepare_suspend_contexts()` before the NO_SLEEP check, so a
  policy rejection tears down readiness/transport first and then has to recover
  through the patch-reuse path.
- Keyed handles are not recognised by the resume machinery:
  - `plaintext_resume_context()` only accepts the plaintext sentinel
    (`UINT32_MAX-2/UINT32_MAX-3`) or native fake `0x13xxxxxx` pairs.
  - `is_resume_synthetic_or_native_fake_pair()` in
    `src/uelf/fpkg_resume_worker.c` has the same limitation.
  - Therefore a keyed mount is not collected into the resume mount list, the
    callback/count check fails, and the resume worker is not scheduled.

### Required work for correct rest mode

1. Make NO_SLEEP only block suspend prepare, never resume/cancel requests.
   Keep `no_sleep` only for failed keyed mounts (sticky until reboot), not for a
   normal mounted keyed package.
2. Teach `plaintext_resume_context()` (`fpkg_manager.c`) about keyed synthetic
   handles:
   - XTS handle in `[KSTUFF_FPKG_KEYED_XTS_HANDLE_0 - 23, KSTUFF_FPKG_KEYED_XTS_HANDLE_0]`
     and CMAC handle `KSTUFF_FPKG_CMAC_HANDLE`;
   - keep the existing plaintext and legacy fake classifications;
   - optional `encrypted` flag per resume mount if needed for diagnostics.
3. Teach `is_resume_synthetic_or_native_fake_pair()` / the caller in
   `fpkg_resume_worker.c` about keyed handles and verify the slot/context match
   (handle -> slot -> `slot->ctx == context` and index equals
   `fpkg_keyed_index(slot)`); note the existing pair counter
   `fpkg_plaintext_key_pairs_outstanding` already includes keyed mounts in this
   fork, so do not add `fpkg_keyed_count()` a second time.
4. Verify whether the `context` received by the resume worker is the original
   a53io ctx or the shadow copy. `fpkg_keyed_of_ctx(context, index)` requires
   the original ctx. If the callback receives a shadow copy, match by slot
   index/pfs pointers instead or carry the original ctx pointer in the shadow.
5. Make `arm_resume_shadow()` and `restore_resume_contexts()` work with mixed
   plaintext/keyed mount counts; the shadow index-disable logic must remain
   valid for keyed indices (the resumed worker must not fall into native SBL
   key handling).
6. Check `restore_fpkg_ready()`/`run_install_locked()` on real S3: A53 resets
   and the patch/key hook must be reinstalled before releasing the app-resume
   gate; keyed table restore (A2) must run in the same window.
7. Test a denied suspend with a failed keyed mount, and a real S3 with a mounted
   keyed package, before enabling rest mode by default.

---

## A2. Restore key table entries after suspend/readiness disable

`fpkg_keyed_reserve()` refuses if any non-free slot's table bytes do not equal
`slot->entry`, or any free slot is non-zero. `PATCH_READY` only flips
`shared_area.fpkg_keyed.ready`; it never rewrites the table. If the a53io ring
buffer state is reset or cleared across S3, then:

- existing mounted packages would read with a zero/missing key;
- the next keyed mount would fail `FPKG_KEYTAB_FAIL_FOREIGN` and latch
  `refused` for the rest of the boot.

Required:

- add `fpkg_keyed_restore_table()` (UELF): re-read the a53io globals, verify
  gap/zero free entries/globals, rewrite every non-free slot entry with
  `clflush + mfence`, revalidate the gap, under a lock that serializes with
  reserve/wipe;
- call it from the `READY_KEYED` handling whenever slots are in use (before
  setting ready), and fail readiness cleanly if the table cannot be restored;
- test after real S3 and after a readiness off/on cycle without S3.

---

## A3. `refused` is cleared by every readiness disable

In `control_fpkg_plaintext_request()` the PATCH_READY disable branch writes
`shared_area.fpkg_keyed.refused = 0`. `refused` is documented as "off until
reboot", but manager calls `publish_ready(0)` on suspend and during every
reinstall. If a foreign/corrupt table set `refused`, a later disable clears the
evidence and a later enable can retry the same invalid table.

Required: keep `refused` sticky until reboot (only clear it when the shared
area is first zeroed at boot, or through an explicit controlled reset that is
not part of normal suspend/reinstall).

---

## A4. Cleanup wipe happens before the unmount syscall ends

`fpkg_p2_handle_cleanup_gp()` calls `fpkg_keyed_quiesce(ctx)` as soon as the
cleanup mutex trap succeeds. `fpkg_keyed_quiesce()` wipes the table entry and
marks the slot FREE immediately. Stock cleanup still has code to execute after
this trap, and another mount could reuse the same slot/entry before the
unmounting syscall returns. A read queued just before cleanup could also race
with the entry wipe.

Required:

- add a `QUIESCED` state: cleanup trap records the slot/ctx and stops it from
  being reused; wipe the table entry and move to FREE at syscall exit
  (`fpkg_p2_syscall_exit` / scope finish path);
- verify that stock cleanup has finished all key puts before the deferred
  wipe; keep `ctx` comparison stale-safe.

---

## A5. Non-atomic slot claim

`fpkg_keyed_reserve()` scans for a FREE slot, writes entry/slot fields, then
stores state RESERVED without a compare-and-swap. It currently relies on the
global SblPfs:sx serializing verifyImage. If another path (DLC mount, worker
thread) enters concurrently, two reservations could pick the same slot.

Required: claim the slot with CAS FREE -> RESERVED before writing the table
entry (revert to FREE on map/write failure), and keep all table writes
serialized with restore/wipe (a small shared-state lock or the kms hold path).

---

## A6. Mounted keyed package with an unverified key hook

`publish_ready` advertises KEYED only when `g_key_hook_verified` is true, but
UELF control merely sets `fpkg_keyed.ready = 0` if KEYED is absent. If a keyed
package is already mounted across a wake and key-hook reinstall fails, the
manager has no explicit refusal path for that mounted package; readiness state
and mounted state can diverge.

Required: define the policy for mounted keyed slots when key hook verification
is lost (e.g. fail readiness with EBUSY/refused, latch reboot, keep resume gate
closed for the affected app). Prefer matching the existing manager readiness
retry/refusal pattern rather than silently setting ready to 0.

---

## A7. No passcode verifier check

`verify_image`/key derivation reads only CNT content id (`cnt_header+0x40`) and
the superblock seed; `pfs_derive_native_keys()` hardcodes passcode `'0' * 32`.
The CNT has a verifier that can distinguish a default-passcode debug package
from a different-passcode package, but the mount staging snapshot is only
0x100 bytes and does not include the CNT KEYS entry data.

Consequence: a non-default-passcode package would derive a wrong XTS key while
CMAC is skipped, producing garbage data instead of a clean rejection.

Required:

- extend the staging/CNT snapshot (or add a bounded entry-table read in the
  mount wrapper) to obtain the KEYS entry verifier;
- compare `SHA3(ekpfs) XOR ekpfs` with the verifier before accepting the keyed
  path; reject the keyed mount cleanly on mismatch;
- bounds-check every CNT offset/count (32-bit big-endian fields) as in the
  mount wrapper's existing validation style.

---

## A8. CMAC/integrity bypass

The A53 mark hook forces the CMAC index to `0x7fe` ("do not verify"). This is
inherent in the current key provisioning model (no CMAC key/slot is supplied).
It does not crash on healthy storage, but bit errors or corrupted blocks are
not detected by the kernel; they can reach the decompressor/game as bad data.

Decision: keep as an explicit documented limitation for this phase; do not
claim integrity for keyed mounts. A future option is to provision a CMAC key
and let the stock verification path run, but that needs additional engine/A53
analysis and is not part of the stability fix.

---

## A9. Experimental KMBP ioctl hijack still active

The baseline commit `feat(uelf): stage native FPKG CNT data and decrypt outer
blocks` added, on top of the pre-keyed working tree:

- `src/uelf/npdrm.c`: KMBP ioctl interception for `0xc0186b07`, `0xc0186b0a`,
  `0xc0186b0b` plus magic user-structure paths (`KMBP_CLEAR_MAGIC`,
  `KMBP_E0_*`), with direct jumps into kernel functions using fixed offsets
  derived from `fpkg_pfs_get_xts_index`:
  - `clear_fn = base - 0x7df790`
  - `set_fn = base - 0x7df7a0`
  - `table = base + 0x21250a0`
- `src/core/core_main.c`: added `SYS_ioctl` to the generic PS4/PS5 syscall hook
  lists (previously only ShellCore had `SYS_ioctl`), and publishes a scratch
  pointer into `gp_probe.outer_test`.
- It is active for every process on every supported firmware with
  `KSTUFF_FPKG_P2 && KSTUFF_KELF_NO_TF`; error paths in `kmbp_handle()` return
  early without completing the syscall; it bypasses the stock kernel KMBP
  semantics and can interfere with any app that uses these ioctls (licensing,
  DLC, media key setup are plausible users).
- The keyed FPKG path has no dependency on these ioctls; it only uses the A53
  key table + index hooks.

Required: remove these baseline experiment hunks (and the associated generic
`SYS_ioctl` hook change) to restore stock ioctl behavior, keeping only the
outer ICV fallback pieces the keyed path does not depend on. Rebuild and
re-test the game and the DLC/licence scenario after removal. If the DLC
behaviour difference is reproducible, compare logs before/after this removal.

---

## A10. Unreachable transient slot reset

`fpkg_keyed_reset_transient()` is only called from `reset_fpkg_transient_state()`
which is reached through `KSTUFF_FPKG_READY_RESET_TRANSIENT`; the FPKG manager
never passes that flag. If a mount syscall dies before mode-0 finish, a
RESERVED/VERIFIED/INDEXING slot can remain occupied until reboot.

Required: invoke transient reset at a defined point (e.g. on readiness
revalidation or a stale-slot sweep keyed by thread liveness) or document the
leak as bounded (24 slots). Prefer a stale-td cleanup in the reservation path.

---

## A11. A53 reinstall and wake assumptions

On real S3 the A53 is reset and the manager reruns `run_install_locked()`. The
second worker pass preflights BootConfig (`0x04e28008 = 0x0001000010000000`)
and stock guard words before writing. If the a53io driver/boot configuration is
not yet ready at that point, the run stops with a preflight mismatch and the
key hook is treated as unconnected; with a keyed package still mounted this
would leave it without a hook after wake. Need a live rest-mode test to confirm
ordering and, if needed, treat this case as a critical restart condition rather
than a silent fallback while keyed slots exist.

---

## A12. Portability and hardcoding

- `FPKG_KEYTAB_FIRMWARE_SUPPORTED` is 14.23 only; BootConfig/global addresses
  are hardcoded; `fpkg_has_key_hook` is retail-only. This is intentional for
  this phase but must be verified per firmware before extending.
- KMBP offsets in A9 are even more firmware-specific and currently unchecked.
- `fpkg_keyed` has 24 slots (one bitmap qword), permanent index reservation
  `0x1c0..0x1ef`; adequate for current scope, document concurrency limit.

---

## Recommended implementation order

1. Remove the KMBP ioctl experiment and generic `SYS_ioctl` hook addition (A9);
   rebuild; verify normal game launch and DLC behaviour.
2. Fix NO_SLEEP so only suspend prepare is rejected and resume/cancel paths are
   unchanged (A1 partial); verify the denied-suspend path returns cleanly to
   HDMI/UI without needing a reboot.
3. Implement keyed resume support: manager handle classification, resume worker
   context/slot validation, shadow tests (A1); implement table restore on
   readiness/resume (A2); make `refused` sticky (A3).
4. Defer keyed wipe to syscall exit and add QUIESCED state (A4); atomic slot
   claim (A5); readiness policy for mounted keyed packages (A6).
5. Extend CNT staging/parse for the KEYS verifier and reject non-default
   passcode packages (A7).
6. Clean up transient slot handling (A10), reinstall failure policy (A11), then
   run the live test matrix with explicit approval.

## Live test matrix for the next phase

- Fresh 14.23 retail boot, load kstuff, verify key hook line, launch PPSA31246,
  verify keyed handle/slot and DLC behaviour; unmount cleanly.
- Rest mode with keyed package mounted (after resume support) and with no mount;
  confirm sleep, wake, game resumes and A53 key hook is reinstalled.
- Denied/failed keyed mount path: verify no_sleep only blocks suspend, resume
  still returns to UI, and the slot is freed. Inject failure only with a
  controlled test build.
- Multiple keyed mounts (if a second encrypted debug FPKG is available) and
  repeated mount/unmount cycles; check 24-slot accounting and table residue.
- Rest mode with keyed package after 30+ minutes to exercise APPSWAP/A53MM
  settle timing.

## Reference code map

- Keyed UELF lifecycle: `src/uelf/fpkg_keyed.c`, `src/uelf/fpkg_keyed.h`
- Keyed mount hooks and control: `src/uelf/fpkg.c`
- Resume worker: `src/uelf/fpkg_resume_worker.c`
- Manager rest/resume state machine: `src/fpkg/fpkg_manager.c`
- A53 key hook/install: `src/fpkg/fpkg_key_hook.S`, `src/fpkg/fpkg_patch.c`
- Shared layout/constants: `include/fpkg-keytab.h`, `include/fpkg-control.h`, `src/uelf/shared_area.h`
- Baseline experiment: `src/uelf/npdrm.c`, `src/core/core_main.c`

## Resolution log

- A9: resolved in `0216716` (KMBP ioctl hijack and generic `SYS_ioctl` hook removed).
- A1 (policy): resolved in `07cbbb1` (NO_SLEEP only for failed keyed mounts, resume/cancel pass, rejection before teardown).
- A1 (resume), A2, A3: resolved in `b5f5c85` (keyed resume classification/validation, key-table restore on readiness, sticky `refused`).
- A4, A5, A6: resolved in `7abcd52` (deferred wipe on syscall exit, atomic slot claim, readiness refusal without verified hook/table).
- A7: resolved in `0e4ebe2` (CNT entry-keys verifier read and checked before derivation).
- A10: resolved in `e94468d` (transient keyed slots reclaimed on readiness disable).
- A11: resolved in the commit following this entry (keyed retained mounts without a verified A53 hook latch a critical reboot state instead of falling back silently).
- A8, A12: accepted limitations of this phase; documented in `docs/FPKG-KEYED-MOUNT.md`.
