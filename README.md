# kstuff-ng-14.40-accel

Faster FPKG install on PS5 firmware **14.40** — a timing/round-trip optimization of
[Fenix46/kstuff-ng-14.xx](https://github.com/Fenix46/kstuff-ng-14.xx) `v0.1.5`.

On 14.40 the ELF-load to `FPKG patch installed successfully` popup originally takes
**~28–29 s** (measured from `core_main entry` in `/data/kstuff_p3.log`). This repo brings
it down to **~9.8 s (stable)** or **~8.7 s (turbo)** with all runtime features
(shellcore patches, FPKG P2, FSELF P3, power hooks, crypt hooks) unchanged from upstream.
Both builds also serialize pldmgr autoload via elfldr-hold so other payloads can no longer
crash during the arming window, with **no `!delay` item needed** in `autoload.txt`.

## Variants

| Variant | Binary | SHA-256 | entry → popup | install `total_ms` | Notes |
|---|---|---|---|---|---|
| **Stable** (T33, recommended) | `dist/kstuff-ng-14.40-stable-T33.elf` | `1d8157d6a0a455903f8244de9b7e90f5fa01b7985b5a591a5470caf0dfaee84c` | **~9.83 s** | 6676 ms | Full readback verification of all four raced PTEs/descriptors + up to 3 retries, plus elfldr-hold (event-driven, `EXTRA=0`). Rebuilt on upstream v0.1.5. A missed race is retried or reported, never silent. |
| **Turbo** (T34) | `dist/kstuff-ng-14.40-turbo-T34.elf` | `d895a69540e2cd4de16a3fee43c3ca053d58520dda175af5c0fc48b424100253` | **~8.7 s** | ~5525 ms | Skips the ~1.14 s merged readback, trusts worker reply (`nonce/marker/status/verified/publications`), plus elfldr-hold. Rebuilt on upstream v0.1.5. If a race ever misses, the load may hang/crash; reboot and use the stable build. |

Both variants are built from this tree: `KSTUFF_SKIP_RACE_VERIFY=0` → stable, `=1` → turbo,
with `KSTUFF_ELFLDR_HOLD=1 KSTUFF_ELFLDR_HOLD_EXTRA_MS=0`.

## Measured timeline (T31/T33, same code path, cold boot)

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

Includes all upstream v0.1.5 fixes (rest-mode resume worker across firmwares via `cleanup_kthread_resume_delta`, reusable native/resident patch on no-mount resume, legacy PS4 FPKG fake-key handle generations, uelf resume/shared-area tweaks) with the accel deltas re-applied on top.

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
3. **`src/fpkg/a53_transport.c`** — `initialize_mailbox()` gained a fast probe across the
   known mailbox layouts (falls back to the original path when not applicable).
4. **`src/fpkg/fpkg_manager.c/.h`** — A53 transport is pre-warmed in a background thread
   started during `core_main`, hiding the first `IOCTL_START` coredump (~1.07 s);
   `install_msgbuf()` waits for/reuses it.
5. **`src/fpkg/fpkg_msgbuf_backend.c`** — after transport warm-up the first pre-read
   window (`0x100008`, ~1.14 s) is prefetched into a heap buffer in the background and
   reused by `alias_install_1423()` (heap allocation keeps the ELF's last LOAD `memsz`
   unchanged — a static 128 KB buffer makes elfldr silently skip the ELF).
6. **`src/fpkg/fpkg_msgbuf_backend.c`** — merged four-race readback (`0x102e40`,
   `0x1c478` bytes) verifies test/exec/disp/gate in one A53 round-trip; turbo build
   (`-DKSTUFF_SKIP_RACE_VERIFY=1`) skips it.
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
# Stable (~9.83 s, autoload-safe)
make -j8 ALIAS_RACE_GRACE_MS=10 ALIAS_RACE_COPY_SIZE=0x2000 KSTUFF_SKIP_RACE_VERIFY=0 \
  KSTUFF_ELFLDR_HOLD=1 KSTUFF_ELFLDR_HOLD_EXTRA_MS=0
# Turbo (~8.7 s, autoload-safe)
make -j8 ALIAS_RACE_GRACE_MS=10 ALIAS_RACE_COPY_SIZE=0x2000 KSTUFF_SKIP_RACE_VERIFY=1 \
  KSTUFF_ELFLDR_HOLD=1 KSTUFF_ELFLDR_HOLD_EXTRA_MS=0
```

The resulting `kstuff.elf` should hash to the values in the table above
(reproducible with the same SDK/toolchain).

## Usage

Load it like the upstream payload (place it in your payload directory / upload via
your payload manager). On 14.40 retail the first FPKG patch will report success ~8.7–9.7 s
after the ELF starts instead of ~28–29 s.

> Only the 14.40 retail `alias_install_1423` path was tuned and tested.

## Notes / risk

- The optimized build has been cold-boot-verified across many iterations (T12 → T31);
  the race always succeeded on the first attempt (`events=1`, 0 retries), so
  `worker verified=74 publications=4`.
- Stable keeps full verification: a failed race retries, then returns
  `FPKG_PATCH_REBOOT_REQUIRED` (no crash, no bad mapping persists).
- Turbo removes that check for 1.14 s. Prefer stable for daily use; comments/PRs welcome.
- elfldr-hold: verified that elfldr's 9021 is single-threaded (pending connections wait in
  backlog). If your loader handles connections concurrently, hold has no effect and you
  are back to the plain concurrent behavior. Upload slot is derived from the filename
  prefix in pldmgr (`local/kstuff-ng` for `kstuff-ng-*.elf`).

## Credits & license

Based on [Fenix46/kstuff-ng-14.xx](https://github.com/Fenix46/kstuff-ng-14.xx)
(v0.1.4, GPL-3.0). Upstream README is kept at `README.upstream.md`.
This repository is distributed under the same GPL-3.0 license (`LICENSE`).

Upstream v0.1.5 credits: Pyro1992, Zha0yuE (PR #28), xEsurient (PR #31); see `README.upstream.md`.
