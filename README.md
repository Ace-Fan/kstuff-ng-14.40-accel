# kstuff-ng-14.40-accel

Faster FPKG install on PS5 firmware **14.40** — a timing/round-trip optimization of
[Fenix46/kstuff-ng-14.xx](https://github.com/Fenix46/kstuff-ng-14.xx) `v0.1.5`, with a
complete rest-mode wake fix for retained FPKG mounts.

On 14.40 the ELF-load to `FPKG patch installed successfully` popup originally takes
**~28–29 s**. This repo brings it down to **~9.6 s (stable)** or **~8.5 s (turbo)**
(measured from `args ok` in `/data/kstuff_p3.log`) with all runtime features
(shellcore patches, FPKG P2, FSELF P3, power hooks, crypt hooks) unchanged from upstream.
Both builds also serialize pldmgr autoload via elfldr-hold so other payloads can no longer
crash during the arming window, with **no `!delay` item needed** in `autoload.txt`.

## Variants (v0.1.9)

| Variant | Binary | SHA-256 | `args ok` → popup | install `total_ms` | Notes |
|---|---|---|---|---|---|
| **Stable** (test58, recommended) | `dist/kstuff-ng-14.40-stable-test58.elf` | `f7d2cd88763972c1498d1e307e5a942efcbf9a532df58bcca52ff1cd72261495` | **~9.6 s** | ~6.5 s (+2.2 s serialized prewarm) | Full readback verification of all four raced PTEs/descriptors + up to 3 retries, elfldr-hold (`EXTRA=0`), prewarm serialized at the end of `core_main`, wake watchdog, early p3 logging. Arming window 0.66 s. Hardware-verified: cold boot 8/8 autoload + standby→wake (reinstall 8.5 s → `request=0x1 confirmed`). |
| **Turbo** (test58) | `dist/kstuff-ng-14.40-turbo-test58.elf` | `832a8b10bb2243b1720aaa73978fb9a41bb15073fbdfcb9402e460b35934d986` | **~8.5 s** (est.) | ~5.4 s (est.) | Same fixes as stable; skips the ~1.14 s merged readback and trusts the worker reply. Not yet re-tested on hardware at release time. If a race ever misses, the load may hang/crash; reboot and use the stable build. |

Both variants are built from this tree: `KSTUFF_SKIP_RACE_VERIFY=0` → stable, `=1` → turbo,
with `KSTUFF_ELFLDR_HOLD=1 KSTUFF_ELFLDR_HOLD_EXTRA_MS=0 KSTUFF_DIAG_SLOW=0`.

## v0.1.9: short arming window (aligns with v1.06) + early crash logging

### What changed since v0.1.8
1. **`core_main` diagnostic settle pauses are now compiled out** (`KSTUFF_DIAG_SLOW=0`
   default, `src/core/core_main.c`, `Makefile`): ElKerninoStuff 0.1.5 kept the debug
   `usleep()` settle pauses always on (KB loop 60 ms, S2–S6 2 ms, TSS/IDT reads 120 ms ×9,
   H-block 150 ms ×3, H3–H16 10 ms — ~2.3 s in total). They are now `diag_settle(us)`,
   a no-op unless the build sets `KSTUFF_DIAG_SLOW=1`. v1.06 compiles the same pauses to
   no-ops by default, which is why its arming window finishes before pldmgr's autoload
   burst.
   - `args ok → DIAG S6 power hooks installed`: **3.00 s → 0.66 s**
   - `elfldr hold released after`: **5.36 s → 3.01 s**
   - `args ok → FPKG patch installed successfully`: **11.9 s → 9.6 s**
   - Kernel stability on 14.40 is *not* affected: hardware-verified cold boot, all race
     rounds with 0 retries, 8/8 autoload payloads done.
2. **Early p3 logging** (`p3_start_logging()` at the top of `main()`): the p3 file writer
   (100 ms fsync) and klog relay threads now start before `args ok`. Previously they were
   only created at the end of `main()`, so lines logged during `core_main` sat in a 16 KB
   memory queue and were lost when a boot hard-froze (several diagnostic builds left
   zero bytes in `/data/kstuff_p3.log`). Purely diagnostic; timings unchanged.
3. `elfldr-hold` remains required: builds without it (test55/test56) hard-froze during
   autoload on 14.40 regardless of arming-window length.

### Hardware verification (test58, stable, 14.40)
```
39.927  DIAG P3 relay start → args ok / hold connected
40.586  DIAG S6 power hooks installed            (0.66 s)
40.661  A53 prewarm start → rc=0 (41.726) → wait state=2 elapsed_ms=2220 (42.881)
42.885  core_main returned 0
42.936  elfldr hold released after 3009ms
49.541  DIAG INSTALL result=0 total_ms=6570
49.544  FPKG patch installed successfully        (9.62 s from args ok)
autoload: 8/8 done (kstuff + 6 payloads + onionhen)
standby → wake: state=1000 → reinstall 8495 ms → request=0x1 confirmed
```
Also verified: test54 (same change without early logging) 2/2 standby→wake; test53
baseline warmed/installed normally; test53/54/58 wake paths all complete
`worker-kekcall-done pending=0` → `complete-gate req=0x1`.

## v0.1.8: boot-install hang fix and wake diagnostics

### Symptom fixed
- **Intermittent**: kstuff banner loads, but FPKG games will not open / the patch install
  stalls until a forced reboot.

### Root cause and fixes
1. **A53 prewarm no longer races `core_main` kernel R/W** (test51,
   `src/fpkg/fpkg_manager.c`, `src/core/core_main.c`): the prewarm thread used to start
   early inside `core_main`, concurrently calling the non-thread-safe `kernel_copyout`
   pipe while `core_main` was still using it — an occasional deadlock (P3 relay stuck at
   `stage=p2`, installer holding `kstuff_krw_lock` waiting for prewarm forever). Prewarm
   now starts at the end of `core_main` after all kernel R/W work, and is awaited
   (`fpkg_manager_wait_prewarm()`, 8 s cap) so install runs strictly serialized.
2. **Fixed `elapsed_ms` unsigned underflow in the prewarm waits** (test52): the old
   `(t1.tv_nsec - t0.tv_nsec) / 1000000` turned a negative nanosecond difference into
   ~1.8e19 ms, so the `core_main` wait exited on its first iteration (logged as
   `elapsed_ms=18446744073082`) and never actually waited. Added a signed-borrow
   `elapsed_ms_since()`; the installer's 3 s wait now also uses `CLOCK_MONOTONIC`.
3. **Wake-progress watchdog** (test53): starts at `req-enter`; if the request is still not
   confirmed/denied after 30 s it writes `wake-watchdog stall elapsed_ms=… req=… validation=… state=…`
   to the fsync'd `/data/kstuff_wake_trace.log` and logs an `[!]` line to klog, repeating
   every 30 s; cleared on confirmation/denial. Diagnostics only, no flow change.
4. **Explicit prewarm timeout / fallback logs** (test53).

## v0.1.7: rest-mode wake fix (14.40)

### Symptoms fixed
- Wake from rest with an FPKG game mounted (or kept in the background) used to **hard-freeze**
  during resume, or show **"无法继续使用此游戏 / Cannot continue using this game"** when
  re-entering the game.

### Root causes and fixes
1. **`cleanup_kthread_resume_delta` used the wrong base for 14.40/14.42**
   (`include/fpkg-firmware-profile.h`). The profile stored worker-relative `+0x470` as if it
   were mailbox-relative, so the `RESUME_WORKER` handoff jumped to `0xffffffff807ae330`
   (garbage) instead of the native `ppfs_cleanup_kthread_resume` at `0xffffffff80581af0`
   (`worker + 0x470` = `mailbox - 0x22c3d0`). That wrong jump was the actual cause of the
   hard freeze in earlier accel builds, not an in-kernel deadlock. Corrected delta for
   14.40/14.42: `-0x22c3d0`.
2. **Restored the native `RESUME_WORKER` path** (`src/uelf/fpkg_resume_worker.c`,
   `src/fpkg/fpkg_manager.c`): the resume handler now enters
   `ppfs_cleanup_kthread_resume`, and after the call verifies `pending == 0` and the worker
   suspend bit is cleared. Synchronous trace points were added to
   `/data/kstuff_wake_trace.log` (fsync'd immediately, since the normal klog relay is queued
   and loses its tail on a hard freeze).
3. **No resident-patch reuse when FPKG mounts are retained** (`fpkg_manager_resume`).
   Reusing the resident patch with `mounts > 0` left the mount's kernel state un-restored
   after wake ("无法继续使用此游戏"). Now the resident patch is reused only on a no-mount
   resume (upstream PR #31 behavior); with retained mounts the wake path runs the full
   sequence: wait for `SceAppswapIo` / `SceAppswapComp` / `SceTaskQ: a53mm` to settle
   (3.3 s measured), reinstall the alias-1423 patch (~5.5 s), `restore_resume_contexts`, then
   `RESUME_WORKER`. Total wake to `request=0x1 confirmed`: ~12 s.
4. **A53 prewarm / alias prefetch are consumed once per boot**
   (`src/fpkg/fpkg_manager.c`, `src/fpkg/fpkg_msgbuf_backend.c`, `src/fpkg/a53_transport.c`):
   the prewarmed mailbox state and prefetched window are not reused across suspend (after
   wake the A53/MP4 transport is reset), and the unused `probe_mailbox_fast()` path was
   removed. This prevents `events=0` stalls on the first resume reinstall.

### Verified test log (test49, 14.40, stable)
```
wake trace:
manager-resume reuse=0 rejected=0 resident=0 mounts=1
restore-ready-done rc=0
worker-kekcall-begin → worker-kekcall-done pending=0 susp=0x0
worker-restore-ok
complete-gate-published req=0x1 ready=1
```
p3 log: wake at 349.386 s → APPSWAP/A53MM settled 352.843 s → alias-1423 worker
`status=0 index=74 verified=74 publications=4` 361.325 s → `FPKG patch installed
successfully` 361.334 s → `original FPKG I/O workers ready mounts=1` 361.353 s →
`request=0x1 confirmed` 361.359 s. The FPKG game then kept reading/playing normally.

## Measured timeline (T31/T33 code path, cold boot)

```
core_main entry                 32.462 s
A53 transport prewarm done      34.417 s   (hidden inside core_main)
ALIAS prefetch (0x100008) done  35.566 s   (hidden inside core_main)
validation begin                35.619 s
4 × alias-L2 race               36.657 / 37.728 / 38.802 / 39.876 s   (≈1.015 s each)
merged readback (0x102e40)      39.92 → 41.058 s
worker invoke                   41.06 → 42.112 s
FPKG patch installed            42.121 s   → 9.66 s from entry
```

Turbo removes the merged readback: `41.65 → 50.32 s` = **8.67 s**.

## Upstream v0.1.5 sync

Includes all upstream v0.1.5 fixes (rest-mode resume worker across firmwares via
`cleanup_kthread_resume_delta`, reusable native/resident patch on no-mount resume, legacy
PS4 FPKG fake-key handle generations, uelf resume/shared-area tweaks) with the accel
deltas re-applied on top.

## What changed vs upstream v0.1.4/v0.1.5

1. **`src/core/core_main.c`** — lowered only the pacing delays proven safe on 14.40:
   `H3→H8` and `H9→H16` 120/150 ms → 10 ms, `H2loop` 20 ms → 2 ms, shellcore `S1..S6`
   sleeps 120 ms → 2 ms. The early TSS/IDT/copyout block and `H1/H2/H2a/H2b/KB slot`
   delays are **kept at original values** (lowering them hangs 14.40 — the kernel
   copyout/rpipe bug).
2. **`src/fpkg/a53_transport.c`** — `ALIAS_RACE_COPY_SIZE` now build-time configurable
   (used `0x2000`, 8 KB instead of 1.5 MB) and `ALIAS_RACE_GRACE_MS` used as `10` ms
   instead of 300 ms. Race window shrinks from ~1.8 s to ~10 ms; a missed race is retried
   by the verification loop in the stable build.
3. **`src/fpkg/fpkg_manager.c/.h`** — A53 transport is pre-warmed at the end of `core_main`
   (after all kernel R/W work) and awaited, hiding/absorbing the first `IOCTL_START` coredump
   (~1.08 s) + alias prefetch (~1.14 s); `install_msgbuf()` reuses it. Prewarm/prefetch are
   consumed once per boot (not reused across suspend). The prewarm wait uses a signed
   `elapsed_ms_since()` helper (fixes a ~1.8e19 ms underflow in v0.1.7 and earlier).
4. **`src/fpkg/fpkg_msgbuf_backend.c`** — after transport warm-up the first pre-read
   window (`0x100008`, ~1.14 s) is prefetched into a heap buffer in the background and
   reused by `alias_install_1423()` (heap allocation keeps the ELF's last LOAD `memsz`
   unchanged — a static 128 KB buffer makes elfldr silently skip the ELF).
5. **`src/fpkg/fpkg_msgbuf_backend.c`** — merged four-race readback (`0x102e40`,
   `0x1c478` bytes) verifies test/exec/disp/gate in one A53 round-trip; turbo build
   (`-DKSTUFF_SKIP_RACE_VERIFY=1`) skips it.
6. **`src/uelf/fpkg_resume_worker.c` + `include/fpkg-firmware-profile.h`** — corrected
   `cleanup_kthread_resume_delta` (14.40/14.42: `-0x22c3d0`) and restored the native
   `RESUME_WORKER` cleanup path with post-call pending/suspend verification.
7. **`Makefile`** — new build knobs: `ALIAS_RACE_GRACE_MS`, `ALIAS_RACE_COPY_SIZE`,
   `KSTUFF_SKIP_RACE_VERIFY`.

## elfldr-hold: why autoload used to crash (and the fix)

pldmgr's autoload launches the next payload only 500 ms after each one. On 14.40 kstuff's
ELF-to-popup window is ~9.7 s (vs <1 s on <=13.60 where far-write still exists), and its
first ~3.1 s modify sysentvec, ShellCore, ShellUI, `app.db` and the SblPfs/auth hooks.
Starting `ps5-web-file-manager` or `ps5upload` in that window (helper ELF via 9021,
AppInstUtil/app.db writes, ShellUI attach) panics the console, and it happens with every
kstuff build — the trigger is overlap, not the payload binaries.

elfldr's 9021 listener serves **one connection at a time**. The hold build connects to
`127.0.0.1:9021` right after `args ok` and sends nothing, occupying elfldr's `recv`.
pldmgr's subsequent payloads queue in the listen backlog. Once
`core_main` → `patch_app_db` → `start_shellui_patch_thread` → `fpkg_manager_start_power_monitor`
have all returned (~3.13 s measured), kstuff closes the socket (event-driven, `EXTRA=0`),
and elfldr drains the queue in order. `autoload.txt` stays a plain 5-line list with no
`!delay` item. Verified on a cold boot: release at 3.136 s, all 5 payloads `sssss`,
popup at 9.828 s, 0 race retries.

## Building

Requires the [ps5-payload-sdk](https://github.com/ps5-payload-dev/ps5-payload-sdk)
(native master build with 14.40 support) and its toolchain variables, plus the
`module/` submodules (`git submodule update --init`).

```sh
# Stable (~9.6 s, autoload-safe)
make -j8 ALIAS_RACE_GRACE_MS=10 ALIAS_RACE_COPY_SIZE=0x2000 KSTUFF_SKIP_RACE_VERIFY=0 \
  KSTUFF_ELFLDR_HOLD=1 KSTUFF_ELFLDR_HOLD_EXTRA_MS=0 KSTUFF_DIAG_SLOW=0
# Turbo (~8.5 s, autoload-safe)
make -j8 ALIAS_RACE_GRACE_MS=10 ALIAS_RACE_COPY_SIZE=0x2000 KSTUFF_SKIP_RACE_VERIFY=1 \
  KSTUFF_ELFLDR_HOLD=1 KSTUFF_ELFLDR_HOLD_EXTRA_MS=0 KSTUFF_DIAG_SLOW=0
```

The resulting `kstuff.elf` should hash to the values in the table above
(reproducible with the same SDK/toolchain).

## Usage

Load it like the upstream payload (place it in your payload directory / upload via
your payload manager). On 14.40 retail the first FPKG patch will report success ~8.5–9.6 s
after the ELF starts instead of ~28–29 s.

> Only the 14.40 retail `alias_install_1423` path was tuned and tested.

## Notes / risk

- The optimized build has been cold-boot-verified across many iterations (T12 → T31);
  the race always succeeded on the first attempt (`events=1`, 0 retries), so
  `worker verified=74 publications=4`.
- Rest-mode wake with retained mounts was hardware-verified on 14.40 with T49 (stable):
  wake completes in ~12 s and the mounted FPKG game keeps working. test53, test54 and
  test58 keep the same wake code path and all completed successful wake cycles on hardware
  (reinstall ~8.5 s → `request=0x1 confirmed`, mounted FPKG game keeps playing).
- Arming-window timings are measured from `args ok` to `FPKG patch installed successfully`
  in `/data/kstuff_p3.log`; prewarm runs serialized at the end of `core_main` and adds
  ~2.2 s to `core_main` return while removing all fixed debug settle waits (~2.3 s).
- Stable keeps full verification: a failed race retries, then returns
  `FPKG_PATCH_REBOOT_REQUIRED` (no crash, no bad mapping persists).
- Turbo removes that check for 1.14 s. Prefer stable for daily use; comments/PRs welcome.
- elfldr-hold: verified that elfldr's 9021 is single-threaded (pending connections wait in
  backlog). If your loader handles connections concurrently, hold has no effect and you
  are back to the plain concurrent behavior. Upload slot is derived from the filename
  prefix in pldmgr (`local/kstuff-ng` for `kstuff-ng-*.elf`).

## Credits & license

Based on [Fenix46/kstuff-ng-14.xx](https://github.com/Fenix46/kstuff-ng-14.xx)
(v0.1.5, GPL-3.0). Upstream README is kept at `README.upstream.md`.
This repository is distributed under the same GPL-3.0 license (`LICENSE`).

Upstream v0.1.5 credits: Pyro1992, Zha0yuE (PR #28), xEsurient (PR #31); see `README.upstream.md`.
Rest-mode investigation cross-checked against EchoStretch/kstuff-ng v1.06 / mja00's PR.
