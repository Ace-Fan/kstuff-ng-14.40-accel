<p align="center">
  <img src=".github/assets/kstuff-ng.svg" alt="kstuff-ng - PlayStation 5 payload" width="100%">
</p>

<p align="center">
  <a href="https://github.com/EchoStretch/kstuff-ng/releases/latest"><img src="https://img.shields.io/github/v/release/EchoStretch/kstuff-ng?style=for-the-badge&color=a78bfa&labelColor=171b2b" alt="Latest kstuff-ng release"></a>
  <a href="#compatibility"><img src="https://img.shields.io/badge/PS5-1.00_to_14.42-67e8f9?style=for-the-badge&labelColor=171b2b" alt="PS5 firmware 1.00 to 14.42 - see compatibility"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0-c4b5fd?style=for-the-badge&labelColor=171b2b" alt="GPL-3.0 license"></a>
</p>

<p align="center">
  <strong>FPKG support. FSELF loading. Integrated rest-mode handling.</strong><br>
  Next-generation PS5 kstuff by EchoStretch and the community, built on sleirsgoevy's original kstuff.
</p>

<p align="center">
  <a href="https://github.com/EchoStretch/kstuff-ng/releases/latest"><strong>Download</strong></a> &nbsp; / &nbsp;
  <a href="#getting-started">Getting started</a> &nbsp; / &nbsp;
  <a href="#compatibility">Compatibility</a> &nbsp; / &nbsp;
  <a href="#building-from-source">Build</a> &nbsp; / &nbsp;
  <a href="https://github.com/EchoStretch/kstuff-ng/issues">Report an issue</a>
</p>

---

**[kstuff-ng](https://github.com/EchoStretch/kstuff-ng)** is the next-generation PlayStation 5 kstuff payload, built on **[sleirsgoevy's original kstuff](https://github.com/sleirsgoevy/ps4jb-payloads/tree/bd-jb)** in the `bd-jb` branch of `ps4jb-payloads`. See the [release history](https://github.com/EchoStretch/kstuff-ng/releases) for published builds and release notes.

---

> [!NOTE]
> **Accel fork build (`v106-accel`)** — see [Accel fork: faster 14.xx FPKG load](#accel-fork-faster-14xx-fpkg-load) below. This branch tracks **EchoStretch/kstuff-ng `main`** and layers a few accel-only knobs and diagnostics on top of upstream's own 14.xx FPKG perf series.

## Accel fork: faster 14.xx FPKG load

This branch (`v106-accel`) is upstream **EchoStretch/kstuff-ng `main`** (synced to `3a638b9` / v1.07, which includes the 14.xx FPKG perf series — stock alias window reuse, polled race/worker replies, merged exec+dispatch PTE readback, dropped redundant test race, trimmed readback windows, configurable race copy size, alias-1423 race copy escalation `0x20000 → 0x60000 → 0x171140`, polled MSGBUF read reply validation with `min_text`, kevent only on firmware < 14.00, devkit dispatch read bypass with synthesized hook restore, kernel #GP forwarding to stock int13_handler, multi-slot P2 cleanup tracking, cross-CPU `uelf_rdtsc` guard and opt-in `KSTUFF_DIAG_STDOUT`/`KELF_LD` build fixes — plus re-enabled validated MSGBUF polled completion and alias timing/race fallback hardening (#181), DLC license restore + encrypted FPKG mount with keyed table hardening and alias-1423 diagnostics (#175/#186), Syscall User Dispatch kekcall #8 (#9), P2 #GP dispatch priority by poison class (#184), shutdown/power-gate hardening (#182) and app.db patch overlap (#183)) plus a small accel layer. Where upstream already has an equivalent or newer optimization, upstream's version is used; the accel layer only keeps:

1. **Turbo build** (`KSTUFF_SKIP_RACE_VERIFY=1`, default `0`): skips the post-race merged PTE readback and gate readback. The worker's own record readback, dispatch-window restore readback and the nonce/marker/status/index/verified/publications reply checks stay enforced.
2. **Timing log** (diagnostic only): P3 file/klog writers start at `main()` entry (`KSTUFF_P3_FILE_LOG=1` for the file side) and the install path emits `DIAG ALIAS phase=...`, `DIAG RACE spin_off=... copy=... consumed=... consumed_ms=...` and `DIAG INSTALL result=... total_ms=...` into `/data/kstuff_p3.log`.
3. **macOS host build fixes** in the Makefile (`KELF_LD`, host pattern-rule order, `HOSTCC/HOSTAR/HOSTSTRIP/HOSTOBJCOPY` overridable) and ISA-L compiled against the SDK headers (`-nostdinc`) so the embedded userland has no host libc imports such as `__memcpy_chk`.

`KSTUFF_ALIAS_RACE_COPY_SIZE` keeps upstream's `0x171140` default (from `0712647`). An optional smaller `0x2000` window was validated on 14.40 retail; lower the value only with firmware-specific S3 stress and override on the make command line if wanted.

Build:

```sh
source tools/env.sh
make -j8 KSTUFF_P3_FILE_LOG=1 KSTUFF_SKIP_RACE_VERIFY=0 \
  HOSTCC="clang --target=x86_64-unknown-linux-gnu -fuse-ld=lld" \
  KELF_LD="clang --target=x86_64-unknown-linux-gnu -fuse-ld=lld -Wl,-z,notext" \
  HOSTAR=llvm-ar HOSTSTRIP=llvm-strip HOSTOBJCOPY=llvm-objcopy
# turbo: same command with KSTUFF_SKIP_RACE_VERIFY=1
# optional smaller race copy window (14.40-tested; lower only with S3 stress):
# add KSTUFF_ALIAS_RACE_COPY_SIZE=0x2000
```

Hardware status: the last tested build is the `sync2` (`8f87ebe`) stable build, run on a retail PS5 (14.40) on 2026-12-30: autoload 8/8 completed, `kstuff.elf` resident, ftpsrv/web-file up, alive ≥60 s after install, slot meta checksum matched; `DIAG INSTALL result=0 total_ms=8004` (copy=0x171140, 3 alias races ≈1.88 s each). The `sync3` (`ec89c95`) and `1.07` (`3a638b9`) stable/turbo builds compile cleanly (no host `__memcpy_chk` import; 1.07 keeps the accel DIAG markers and adds upstream's DLC license repair / encrypted FPKG / SUD code) but have **not** been run on hardware yet; turbo and rest-mode wake were not re-tested for `sync2`/`sync3`/`1.07` either. Older releases remain at their tags (`v1.06-accel-sync2`, `v1.06-accel-sync`, `v1.06-accel`).

> [!WARNING]
> Turbo skips the post-race readback, so a race that did not land (or landed partially) is detected only afterwards via the worker response. That normally fails cleanly (`worker invocation failed` / `worker result invalid` → reboot required), but a dirty A53 page-table entry from a partial write can hang the current session until a power cycle. Page-table writes are RAM state rebuilt on boot, so a reboot always recovers.

---

## What it does

kstuff-ng provides kernel and shell patches for **fake packages (FPKGs)** and **fake-signed executables (FSELFs)** on the PlayStation 5. It includes package and executable handling, NPDRM license handling, PFS cryptography, and the system integration needed to keep these components working together.

| Component | Role |
| :--- | :--- |
| **FPKG support** | Installs firmware-specific FPKG patches, with bootstrap retries and readiness checks. |
| **FSELF loading** | Handles fake-signed executables and libraries through the kstuff hooks. |
| **Rest-mode handling** | Coordinates suspend/resume, restores retained FPKG state, and revalidates patch readiness. |
| **Shell integration** | Applies ShellCore patches, watches ShellUI for patching and retries, and updates application database DRM entries. |
| **Crypto** | Uses BearSSL and Intel ISA-L Crypto in the PFS and executable-handling paths. |

> [!IMPORTANT]
> kstuff-ng requires an existing exploit and a compatible payload loader that supplies the PS5 Payload SDK arguments and kernel read/write primitives. Loading this ELF is a step in an established jailbreak setup; the ELF does not provide the initial exploit.

## Getting started

1. **Check compatibility.** Confirm your console firmware and loader are suitable for the release you intend to use.
2. **Download the payload** from the [latest release](https://github.com/EchoStretch/kstuff-ng/releases/latest): **`kstuff.elf`** (with its matching `.sha256` file). This unified build covers both 13.60 and below (TF) and 14.xx (no-TF) using runtime firmware selection.
3. **Load the payload.** Use your existing exploit's compatible ELF-loading workflow to launch the downloaded ELF.
4. **Wait for FPKG readiness.** Allow patch installation to finish before launching an FPKG. The success notification begins with **`FPKG patch installed successfully`** and can include the successful attempt numbers.

The welcome notification appears earlier in initialization. For FPKG use, wait for the separate FPKG success notification.

### Recommended payload order

The [v1.07 release notes](https://github.com/EchoStretch/kstuff-ng/releases/tag/v1.07) recommend this order for loading speed when using these payloads:

```text
kstuff-ng  ->  shadowmountplus  ->  nanodns  ->  ftpsrv
```

This is a startup-order recommendation for that combination, not a list of build dependencies.

<details>
<summary><strong>Verify your download on Windows</strong></summary>

Open PowerShell in the folder containing your download:

```powershell
(Get-FileHash .\kstuff.elf -Algorithm SHA256).Hash
```

Compare the calculated hash with the first field in the accompanying `kstuff.elf.sha256` file from the same release. Letter case does not matter.

</details>

## Compatibility

The **unified build declares firmware support from 1.00 to 14.42** in a single `kstuff.elf` payload (previously split into `kstuff.elf` and `kstuff-14xx.elf` in v1.06). DevKit and TestKit support was added in v1.02. Compatibility still depends on the exact firmware, console type, and available exploit/loader. Consult the selected release's notes for build-specific changes and reported testing.

| Scope | Status |
| :--- | :--- |
| **Release firmware range** | 1.00 to 14.42. |
| **Console types** | Retail, DevKit, and TestKit paths are present. |
| **Retail 1.05, 1.10, 1.11, 1.13** | The current source disables the FPKG/resume manager on these versions because their retail ShellCore hook sites are absent. Core firmware recognition alone does not imply FPKG availability. |
| **14.xx** | 14.00, 14.10, 14.20, 14.22, 14.23, 14.40 and 14.42. Selected automatically at runtime by the single unified `kstuff.elf` payload. 14.00 and 14.10 have had the most testing. |
| **Encrypted PS5 FPKGs** | Retail 14.00 to 14.42, for packages built with the default all-zero passcode. Only 14.00 has been tested on a console. Other packages and firmware versions are unaffected. |

<details>
<summary><strong>Developer note: 14.xx FPKG tables</strong></summary>

The 14.xx FPKG policy/profile tables are always compiled in for the 14.xx versions listed above (no separate `FPKG_FW_14_PLUS` switch). The 14.20 and 14.22 rows use the 14.23 MSGBUF/A53 handler placement and the alias-L2 bootstrap, and the A53 addresses are re-verified against the live dispatch table at install time. The 14.22 kernel addresses are checked against the 14.22 kernel image, but 14.22 has not been hardware-verified. See the [firmware policy](include/fpkg-firmware-policy.h) and [firmware profiles](include/fpkg-firmware-profile.h).

</details>

### 14.xx no-TF runtime path

On 14.xx the hypervisor does not return a kernel-mode `#DB`, so the normal
debug-register / single-step paths cannot complete. A plain `make -j"$(nproc)"`
embeds both the TF KELF blob (`src/kelf`) and the no-TF KELF blob
(`src/kelf_notf`) into one `kstuff.elf` and selects the right path at runtime
(`FWVER >= 0x1400`):

- **No-TF KELF/UELF:** uses `savectx`/`resumectx` and ret-terminated gadgets
  instead of TF single-step.
- **FPKG P2:** handles the no-TF FPKG `verifyImage` path via `SblPfs:sx`
  lock-owner poisoning and return hijack.
- **FSELF P3:** handles no-TF FSELF (fake-signed executables) via `auth sm sx`
  lock-owner poisoning; `KSTUFF_FSELF_P3_NOXO=1` keeps fake-signed modules off the
  execute-only load path.
- **No-TF ASLR disable (14.22-14.42):** hooks `SYS_execve` and uses
  `"application lock"` poisoning plus return-address hijack to force `0x400000`
  base for `ET_SCE_DYNEXEC` images without debug registers.
- **No-TF npdrm:** the ShellCore `ioctl` hook emulates the npdrm verify/decrypt
  commands (`0xC0204E0D`/`0E`/`16`) for debug RIFs at syscall entry, since the
  debug-register mailbox hook cannot be armed on 14.xx. It forces the fake
  license's `endTimestamp` to `INT64_MAX` so an expired entitlement no longer
  shadows it, and falls through to the native ioctl for any other RIF.
- `KSTUFF_KLOGK` (default `1`) writes `kstuff-k:` event lines into the kernel log
  on 14.xx.

No-TF mode replaces the hardware debug-register hooks with lock-owner poisoning
and syscall-entry emulation. The crypto `#GP` hooks are still armed, via the
ret-terminated CR0 chain. PS4 and PS5 FPKGs have been launched, closed and
resumed from rest mode on a retail 14.00 console.

## v1.07 highlights

The [v1.07 release notes](https://github.com/EchoStretch/kstuff-ng/releases/tag/v1.07) report:

- One unified `kstuff.elf` payload covering all supported firmwares from 1.00 through 14.42 automatically at runtime (no separate `kstuff-14xx.elf` needed).
- Encrypted FPKG mounting and multi-PKG DLC automatic license repair on 14.00 to 14.42, plus expired license support on 14.20 and 14.22.
- Major FPKG patch install speedups on 14.20 to 14.42, ASLR disabled (`0x400000`) on 14.00 to 14.42, and optional Syscall User Dispatch (SUD) kekcall `#8`.
- Full shutdown/reboot and Rest Mode lifecycle hardening, multi-slot UELF P2 cleanup and `#GP` dispatch fixes, and FSELF / `.sprx` / 14.xx offset fixes.

See the [release history](https://github.com/EchoStretch/kstuff-ng/releases) for earlier changes and downloads.

## Building from source

The repository's [build workflow](.github/workflows/build.yml) is the reference build recipe. It uses **Ubuntu 24.04**, the **PS5 Payload SDK**, **SQLite 3.46.1 compiled for PS5**, and the pinned crypto submodules.

### Prepare the toolchain

Install the tools used by CI in an Ubuntu environment with Git available:

```sh
sudo apt-get update
sudo apt-get install -y --no-install-recommends \
  build-essential binutils clang-18 lld-18 llvm-18 nasm yasm unzip
```

Build the [PS5 Payload SDK](https://github.com/ps5-payload-dev/sdk) from the commit pinned as `SDK_COMMIT` in the [build workflow](.github/workflows/build.yml). The latest SDK release (v0.50) lacks support for firmware 14.23 and later:

```sh
export PATH="/usr/lib/llvm-18/bin:$PATH"
export PS5_PAYLOAD_SDK="$HOME/ps5-payload-sdk"
git clone https://github.com/ps5-payload-dev/sdk.git ps5-payload-sdk-src
git -C ps5-payload-sdk-src checkout --detach <SDK_COMMIT>
make -C ps5-payload-sdk-src DESTDIR="$PS5_PAYLOAD_SDK" -j"$(nproc)" install
```

Then follow the workflow's **Build SQLite 3.46.1 for PS5** step to install `sqlite3.h` and the PS5 `libsqlite3.a` into that SDK before building.

### Clone and build

With the SDK and SQLite prepared:

```sh
git clone --recurse-submodules https://github.com/EchoStretch/kstuff-ng.git
cd kstuff-ng
make -j"$(nproc)"
```

The output is **`kstuff.elf`** in the repository root, covering both 13.60 and below (TF) and 14.xx (no-TF) at runtime. To reproduce a specific published release, check out its tag (such as `v1.07`) and run `git submodule update --init --recursive` before `make`.

<details>
<summary><strong>Build options and maintenance</strong></summary>

| Option | Default / setup | Purpose |
| :--- | :--- | :--- |
| `PS5_PAYLOAD_SDK` | Set to your SDK installation | Selects the PS5 toolchain and target headers/libraries. |
| `KSTUFF_OBS` | `0` | Set to `1` to compile additional observation counters. |
| `KSTUFF_KLOGK` | `1` | Enables `kstuff-k:` kernel log output on 14.xx. |
| `KSTUFF_P3_FILE_LOG` | `0` | Set to `1` to mirror 14.xx P3 diagnostic relay lines to `/data/kstuff_p3.log`. |
| `KSTUFF_DIAG_SLOW` | `0` | Set to `1` when chasing a load panic: pauses after each load marker so the log gets out. Adds about 7 seconds. |
| `KSTUFF_FSELF_P3_NOXO` | `1` | Keeps fake-signed modules off the execute-only path on 14.xx. |
| `FPKG_A53_LD` | SDK `clang -fuse-ld=lld -Wl,--image-base=0` | Linker for the A53 FPKG worker. |
| `FPKG_RESUME_TIMEOUT_US` | `60000000` | Sets the compiled FPKG resume timeout in microseconds. |

```sh
# Initialize missing crypto submodules.
make modules

# Build with observation counters.
make -j"$(nproc)" KSTUFF_OBS=1

# Remove generated build outputs.
make clean
```

The NG build uses the root Makefile. The older kstuff-lite build script and debug-reader instructions do not apply to this repository.

</details>

## Troubleshooting

| Message or symptom | What to check |
| :--- | :--- |
| **`ps5-kstuff is already loaded`** | The payload detected an existing kstuff instance and refused to initialize again. Check whether your startup workflow already loads it. |
| **`your firmware is not supported`** | Check the release range and exact firmware/console combination. The message can identify the core or ShellCore stage. |
| **`FPKG patch installation failed. FPKG is disabled.`** | FPKG readiness was not established. Save the accompanying `kstuff-ng: fpkg:` logs and report the installation stage and result. |
| **DLC stays locked** | An FPKG installed without kstuff loaded is missing its license. On firmware with FPKG support, kstuff adds missing licenses each time it loads. If it is already running, restart the console and load it again. If the DLC is still locked, attach the `kstuff-ng: license:` logs. |
| **`app.db patch failed`** | Capture the SQLite error text along with the payload version and the preceding initialization logs. |
| **Problems after rest mode** | Include whether the failure occurred during suspend, resume, or the next app launch, and attach the `kstuff-ng: fpkg-resume:` logs if available. |

For [bug reports](https://github.com/EchoStretch/kstuff-ng/issues), include the **release tag or commit**, **firmware**, **console type**, **exploit/loader**, **payload order**, reproducible steps, and relevant logs. Identify whether you used a prebuilt release or a custom build, and list any changed build options.

## Credits

**[sleirsgoevy](https://github.com/sleirsgoevy)** created the original kstuff work. The project points to [ps4jb-payloads, bd-jb branch](https://github.com/sleirsgoevy/ps4jb-payloads/tree/bd-jb) as its original source.

The NG release credits **[EchoStretch](https://github.com/EchoStretch)** for the new design, **[AsakuraFuuko](https://github.com/AsakuraFuuko)** for the FPKG method for firmware 12.00 to 13.60, and **[drakmor](https://github.com/drakmor)** for its integration and code cleanup.

Thanks also to **[Mart](https://github.com/mja00)**, **[ArkSama](https://github.com/ArkSama)**, **[zecoxao](https://github.com/zecoxao)**, **[flatz](https://github.com/flatz)**, **[idlesauce](https://github.com/idlesauce)**, **[buzzer-re](https://github.com/buzzer-re)**, **[Al-Azif](https://github.com/Al-Azif)**, **[Pharaoh2k](https://github.com/Pharaoh2k)**, and everyone who has contributed code, testing, and fixes. See the [release history](https://github.com/EchoStretch/kstuff-ng/releases) for contribution details.

Related work: [kstuff-lite](https://github.com/EchoStretch/kstuff-lite). Crypto dependencies: [BearSSL](https://www.bearssl.org/) and [Intel ISA-L Crypto](https://github.com/intel/isa-l_crypto).

## License

kstuff-ng is licensed under the [GNU General Public License v3.0](LICENSE). Third-party components retain their respective licenses and notices.

---

<p align="center">
  <a href="https://github.com/EchoStretch/kstuff-ng/releases/latest">Download latest</a> &nbsp; / &nbsp;
  <a href="https://github.com/EchoStretch/kstuff-ng/releases">Release history</a> &nbsp; / &nbsp;
  <a href="https://github.com/EchoStretch/kstuff-ng/issues">Report an issue</a> &nbsp; / &nbsp;
  <a href="https://github.com/sleirsgoevy/ps4jb-payloads/tree/bd-jb">Original kstuff</a>
</p>
