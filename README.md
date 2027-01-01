# kstuff-ng-14.40-accel (`main` branch)

Faster FPKG install on PS5 firmware **14.40** — an accel layer on top of
**[Fenix46/kstuff-ng-14.xx](https://github.com/Fenix46/kstuff-ng-14.xx) (ElKerninoStuff) `main`**
(`2d231ff`, `v0.2.0`), keeping the upstream FPKG/FSELF/rest-mode functionality intact.

This branch was previously based on ElKerninoStuff `v0.1.5` + stack of wake/prewarm fixes
(`v0.1.5-accel` … `v0.1.9-accel`), re-synced onto Fenix46 `v0.1.7` (`f95aaa9`) / `6d3ac50`, and is
now synced to Fenix46 `main` `2d231ff` (2027-01-01, ElKerninoStuff 0.2.0: native keyed encrypted
FPKG mounts through the A53 key hook for all 14.00–14.42 profiles, DLC diagnostics, minimal release
P3 log with throttled fsync/rotation, 14.00–14.40 wake optimizations (10 ms idle, `0x10000` first
race, split pre-read, 0.5/1.2 s APPSWAP, kevent kept), 14.42 RIF/scanner fixes and P2 cleanup race
fixes). The upstream `README.md` of `v0.2.0` is kept in [`README.upstream.md`](README.upstream.md).

## Repository branches

| Branch | Upstream synced to | Notes |
|---|---|---|
| **`main`** (this branch) | Fenix46/kstuff-ng-14.xx `main` (`2d231ff`, v0.2.0) | ElKerninoStuff + accel layer below |
| `v106-accel` | EchoStretch/kstuff-ng `main` (`ec89c95`) | v1.06 accel (turbo, P3 DIAG) |
| `p2k-accel` | Pharaoh2k/kstuff-ng-p2k `main` (`0354d5f`, v1.06.4) | p2k accel, encrypted FPKG/keyed/DLC license repair |

## What upstream v0.1.7 already covers (no longer carried as fork patches)

The old `v0.1.5`-based fork carried workarounds that are now part of ElKerninoStuff upstream:

- **Short arming window**: `KSTUFF_DIAG_SLOW` now defaults to `KSTUFF_RIK_PROBE` (`0`), so the
  diagnostic `diag_settle()` pauses are compiled out by default.
- **Rest-mode wake fix on 14.40/14.42**: `cleanup_kthread_resume_delta` is stored worker-relative
  (`+0x470`, i.e. `ppfs_cleanup_kthread_resume` at `worker + 0x470`), the same absolute address as
  the fork's former mailbox-relative `-0x22c3d0` correction.
- **Full reinstall when FPKG mounts are retained**: the resident patch is reused only for a clean
  `SUSPEND_PREPARE` rejection with no plaintext mounts; real S3 wakes reinstall the A53 patch and
  restore resume contexts on their own.
- **A53 alias fast path**: merged pre-read of L1/L2/dispatch, polled race/reply handling,
  combined exec/dispatch readback, no-TF ASLR disable, boot-speed/mprotect/stack-protector fixes,
  RIF signature fixes and ppfs cleanup hardening (see `README.upstream.md`).

Because of this, the old fork's `v0.1.7-accel`/`v0.1.8-accel` wake trace file
(`/data/kstuff_wake_trace.log`) and wake watchdog are not carried forward; upstream 0.1.7 handles
resume timeouts/cancellation and shutdown quiescing itself.

## Accel layer kept on this branch

1. **A53 prewarm + alias pre-read prefetch** (`src/fpkg/fpkg_manager.c`,
   `src/fpkg/fpkg_msgbuf_backend.c`, `src/core/core_main.c`): at the very end of `core_main`, after
   all kernel R/W work, a detached thread initializes the A53 transport and prefetches the
   `0x100008..0x11F460` alias pre-read window; `fpkg_manager_wait_prewarm()` then waits (8 s cap)
   before `core_main` returns. This hides the first `IOCTL_START` coredump (~1.08 s) and the
   initial pre-read (~1.14 s) behind `core_main` teardown. Prewarm/prefetch are consumed once per
   boot and never reused after rest mode.
2. **Race copy window override** (`KSTUFF_ALIAS_RACE_COPY_SIZE`, default `0x171140`, range
   `0x8000..0x171140`): adopts upstream EchoStretch's conservative `0x171140` default (from
   `0712647`: lower values need per-firmware S3 stress; `0x80000` broke S3 wake on 14.42). The
   knob remains overridable for the `0x2000` setting validated on 14.40 retail (covers the
   `0x4044` builder read).
3. **Turbo build** (`KSTUFF_SKIP_RACE_VERIFY=0` stable / `=1` turbo): turbo skips the post-race
   PTE/alias readback verification (test, merged exec/dispatch, gate) and trusts the worker reply;
   it logs `(readback skipped)` for each skipped check. Worker reply checks stay enforced.
4. **Diagnostics in `/data/kstuff_p3.log`** (`KSTUFF_P3_FILE_LOG=1`):
   - `p3_start_logging()` runs at the top of `main()` so the P3 file writer/klog relay start
     before `args ok`.
   - `kstuff_p3_log()` bridges FPKG/alias timing lines into the P3 relay regardless of foreground
     game blocking `klog_printf`.
   - Emits `DIAG ALIAS phase=preflight-start/races-start/readback-done/invoke-start/worker-done`,
     `DIAG RACE spin_off=… max_ms=… copy=… consumed=… writes=…`,
     `DIAG INSTALL result=… total_ms=…`, plus accel's `DIAG A53 prewarm` and
     `DIAG ALIAS prefetch read` lines.
5. **macOS build fixes**: the `src/core/%.o` rule is placed before the generic `%.o` rule (GNU make
   3.81 picks the first matching pattern rule), and `ISAL_CFLAGS` adds `-nostdinc -isystem
   $(BSD_HDRS)` so the ISA-L objects do not pull in `__memcpy_chk` from the host headers.

> [!NOTE]
> The earlier **elfldr-hold** patch (holding elfldr's TCP listener on 9021 during arming) was
> **removed**. It was a workaround for a pldmgr autoload race that Fenix46 `v0.1.7` no longer
> exposes: a no-hold build was validated on retail 14.40 (autoload 8/8 completed with queued
> payloads launching inside the arming window, `DIAG INSTALL result=0 total_ms=10746`, no hang),
> so the code and its `KSTUFF_ELFLDR_HOLD` / `KSTUFF_ELFLDR_HOLD_EXTRA_MS` knobs are gone.

## Build

Requires the PS5 Payload SDK (`PS5_PAYLOAD_SDK`), yasm/nasm, clang/LLVM and the pinned
`module/BearSSL` + `module/isa-l_crypto` submodules (`make modules`).

```sh
make -j8 KSTUFF_P3_FILE_LOG=1 KSTUFF_SKIP_RACE_VERIFY=0 \
  HOSTCC="clang --target=x86_64-unknown-linux-gnu -fuse-ld=lld" \
  KELF_LD="clang --target=x86_64-unknown-linux-gnu -fuse-ld=lld -Wl,-z,notext" \
  HOSTAR=llvm-ar HOSTSTRIP=llvm-strip HOSTOBJCOPY=llvm-objcopy
```

Output is `kstuff.elf` (the Fenix build produces one ELF covering 14.00–14.42 via the native
14.23/14.40/14.42 firmware switch applied by `scripts/patch_fw_1423.py`). Stable artifacts built
for this sync are in `dist/`:

| Variant | File | SHA-256 |
|---|---|---|
| Stable (`KSTUFF_SKIP_RACE_VERIFY=0`) | `dist/kstuff-ng-14.40-0.2.0-accel-stable.elf` | see `dist/SHA256SUMS` |
| Turbo (`KSTUFF_SKIP_RACE_VERIFY=1`) | `dist/kstuff-ng-14.40-0.2.0-accel-turbo.elf` | see `dist/SHA256SUMS` |

## Status

- **2027-01-01 upstream sync (`sync3`)**: all three branches merged their upstream heads and
  rebuilt (stable/turbo, no `__memcpy_chk`):
  - `main` ← Fenix46 `2d231ff` (ElKerninoStuff 0.2.0): native keyed encrypted FPKG mounts via the
    A53 key hook for all 14.00–14.42 profiles (CNT passcode verifier, keyed resume/key-table
    restore, rest-mode blocked while keyed mounts exist), DLC diagnostics (multi-fw ShellCore
    layout, per-hook probe), minimal release P3 log with throttled fsync/rotation, 14.00–14.40
    wake optimization (10 ms idle, `0x10000` first race, split pre-read, 0.5/1.2 s APPSWAP, kevent
    kept), 14.42 RIF/scanner fixes, 14.00 RifMgr ioctl signature fix, P2 cleanup rearm race fixes.
  - `v106-accel` ← EchoStretch `ec89c95`: alias-1423 race copy escalation
    (`0x20000 → 0x60000 → 0x171140`), devkit dispatch read bypass with synthesized hook restore,
    unhandled kernel #GP forwarding to stock int13_handler, multi-slot P2 cleanup tracking,
    cross-CPU `uelf_rdtsc` underflow guard, opt-in `KSTUFF_DIAG_STDOUT`/`KELF_LD` build fixes.
    Still no encrypted FPKG / DLC license restore (reverted upstream in `c44d7a0`).
  - `p2k-accel` ← Pharaoh2k `0354d5f` (v1.06.4): DLC license restore + encrypted FPKG re-landed
    (`bb13a22`), validated MSGBUF polled completion re-enabled when the coredump layout matches,
    app.db patch overlapped with async A53 install, monotonic-ns idle settle, full shutdown /
    ShellUI quiesce / power-gate hardening, alias-1423 failure-stage+DMA+MP4 diagnostics,
    race reply fallback / `security_flags` restore / app.db auth isolation fixes.
  - Conflict resolution kept upstream as the base and re-applied the accel layer (turbo skip,
    P3 `DIAG` lines, prewarm/prefetch + prefetch reuse adapted to the split pre-read, race copy
    override). Built from these trees; **not yet run on retail hardware** (last hardware data is
    `sync2` below).
- **2026-12-30 upstream sync (`sync2`)**: all three branches merged their upstream heads and
  rebuilt (stable/turbo, no `__memcpy_chk`):
  - `main` ← Fenix46 `6d3ac50`: single-pass ShellCore scan with PML1 cache, monotonic alias
    polling, async DB overlap, RIF scan boundary fix, alias-1423 race copy escalation
    (`0x20000 → 0x60000 → 0x171140`), MP4 fast-notify bit `0x10` with the fixed 15 s hold on 14.40
    wake dropped (14.42 kevent + 100 ms idle-wait compatibility restored in `1707259`), richer
    alias-1423 failure diagnostics, mailbox/spin clock hardening.
  - `v106-accel` ← EchoStretch `8f87ebe`: polled MSGBUF read reply validation (`min_text`), kevent
    only on firmware < 14.00, kmalloc pool top-up/freeze before IDT handover, license restore,
    `.20/.22` expiry, affinity restore, encrypted FPKG support (later partially reverted upstream).
  - `p2k-accel` ← Pharaoh2k `747e7c4` (v1.06.3): encrypted FPKG / license / key hooks
    (`fpkg_key_hook.S`, `fpkg_license.c`, `uelf/fpkg_keyed.c`), race copy escalation to
    `KSTUFF_ALIAS_RACE_COPY_SIZE`, `alias_1423_install_gate()` returning `FPKG_PATCH_*`,
    `g_alias_worker_mapped`, `KSTUFF_GC_LOCK_POISON` fix, payload-manager CI workflow.
  - Conflict resolution kept upstream as the base and re-applied the accel layer (turbo skip,
    P3 `DIAG` lines, prewarm/prefetch, `KSTUFF_ALIAS_RACE_COPY_SIZE` override).
  - `sync2` stable builds were verified on retail 14.40 hardware on 2026-12-30 (cold boot,
    autoload 8/8, `kstuff.elf` resident, ≥60 s stable, slot meta checksum matched, fresh
    `/data/kstuff_p3.log` session):
    - `main` (`138d4f1b…`): `DIAG INSTALL result=0 total_ms=1411` — A53 prewarm 1.07 s +
      alias-1423 prefetch (0.24 s), 3 alias races at `copy=0x20000` (≈162 ms each).
    - `v106-accel` (`a7b7002d…`): `total_ms=8004`, 3 alias races at `copy=0x171140` (≈1.88 s each).
    - `p2k-accel` (`aa9df865…`): `total_ms=3695`, `result=1` (`FPKG_PATCH_SUCCESS_KEYED`,
      encrypted-FPKG key hook verified), 3 alias races at `copy=0x20000` (≈163 ms each) plus one
      keyed verification race.
    - Turbo and standby→wake were not re-tested for `sync2`.
- `v106-accel` and `p2k-accel` were synced to their upstreams, built (stable/turbo, no
  `__memcpy_chk`) and their stable builds were run on a retail 14.40 PS5 on 2026-12-29:
  autoload 8/8 done, `kstuff.elf` resident, ≥60 s stable, `DIAG INSTALL result=0`
  (`v106`: `total_ms=6553`; `p2k`: `total_ms=7980`, copy=0x171140).
- `main` was re-synced to Fenix46 `v0.1.7`; both variants build cleanly. Fenix46 `v0.1.7` wake: `state=1000` →
  `request=0x1 confirmed` in **27.29 s** (upstream 15.00 s APPSWAP/A53MM settle wait +
  `DIAG INSTALL total_ms=12020`, 4 alias races, prewarm/prefetch; autoload 8/8, game retained);
  cold boot install `total_ms=10672` (prewarm 1.32 s + prefetch, 4 races ≈1.88 s each). The
  language-game load-to-menu time and runtime probe throughput match `v106-accel`/`p2k-accel`
  within noise. `elfldr-hold` has been removed from this branch (see note above); the no-hold
  build was verified on the same 14.40 unit (`total_ms=10746`, autoload 8/8, no hang).
  Previous `v0.1.9-accel` binaries remain at tag `v0.1.9-accel`.
