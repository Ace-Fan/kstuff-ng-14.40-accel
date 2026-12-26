# kstuff-ng-14.40-accel

Faster FPKG install on PS5 firmware **14.40** — a timing/round-trip optimization of
[Fenix46/kstuff-ng-14.xx](https://github.com/Fenix46/kstuff-ng-14.xx) `v0.1.4`.

On 14.40 the ELF-load to `FPKG patch installed successfully` popup originally takes
**~28–29 s** (measured from `core_main entry` in `/data/kstuff_p3.log`). This repo brings
it down to **~9.7 s (stable)** or **~8.7 s (turbo)** with all runtime features
(shellcore patches, FPKG P2, FSELF P3, power hooks, crypt hooks) unchanged from upstream.

## Variants

| Variant | Binary | SHA-256 | entry → popup | install `total_ms` | Notes |
|---|---|---|---|---|---|
| **Stable** (T27) | `dist/kstuff-ng-14.40-stable-T27.elf` | `775c2bb349473f5cbc3c5324bbd3ca4e75dafc1550d8cf9744db0bb304962e0c` | **~9.66 s** | 6493 ms | Full readback verification of all four raced PTEs/descriptors + up to 3 retries. A missed race is retried or reported, never silent. |
| **Turbo** (T28) | `dist/kstuff-ng-14.40-turbo-T28.elf` | `a21cdd3da023b448a0ed4e15fce6bca03b8d4e55f4ceb2078aadd2d315539ffa` | **~8.67 s** | 5540 ms | Skips the ~1.14 s merged readback, trusts worker reply (`nonce/marker/status/verified/publications`). If a race ever misses, the load may hang/crash; reboot and use the stable build. |

Both variants are built from this tree: `KSTUFF_SKIP_RACE_VERIFY=0` → stable, `=1` → turbo.

## Measured timeline (T27, cold boot)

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

## What changed vs upstream v0.1.4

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

## Building

Requires the [ps5-payload-sdk](https://github.com/ps5-payload-dev/ps5-payload-sdk)
(native master build with 14.40 support) and its toolchain variables, plus the
`module/` submodules (`git submodule update --init`).

```sh
# Stable (~9.66 s)
make -j8 ALIAS_RACE_GRACE_MS=10 ALIAS_RACE_COPY_SIZE=0x2000 KSTUFF_SKIP_RACE_VERIFY=0
# Turbo (~8.67 s)
make -j8 ALIAS_RACE_GRACE_MS=10 ALIAS_RACE_COPY_SIZE=0x2000 KSTUFF_SKIP_RACE_VERIFY=1
```

The resulting `kstuff.elf` should hash to the values in the table above
(reproducible with the same SDK/toolchain).

## Usage

Load it like the upstream payload (place it in your payload directory / upload via
your payload manager). On 14.40 retail the first FPKG patch will report success ~8.7–9.7 s
after the ELF starts instead of ~28–29 s.

> Only the 14.40 retail `alias_install_1423` path was tuned and tested.

## Notes / risk

- The optimized build has been cold-boot-verified across many iterations (T12 → T28);
  the race always succeeded on the first attempt (`events=1`, 0 retries), so
  `worker verified=74 publications=4`.
- Stable keeps full verification: a failed race retries, then returns
  `FPKG_PATCH_REBOOT_REQUIRED` (no crash, no bad mapping persists).
- Turbo removes that check for 1.14 s. Prefer stable for daily use; comments/PRs welcome.

## Credits & license

Based on [Fenix46/kstuff-ng-14.xx](https://github.com/Fenix46/kstuff-ng-14.xx)
(v0.1.4, GPL-3.0). Upstream README is kept at `README.upstream.md`.
This repository is distributed under the same GPL-3.0 license (`LICENSE`).
