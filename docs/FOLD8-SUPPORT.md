# Galaxy Z Fold8 support

**Root My Galaxy Fold8** enables one identity:

| Field | Value |
|---|---|
| Phone | Samsung Galaxy Z Fold8 |
| Model | `SM-F971B` (dual-SIM units report `SM-F971B/DS`) |
| `Build.DEVICE` | `h8q` |
| Firmware | `F971BXXS5AZL5` |
| `uname -r` | `6.12.58-android16-6-p3cde1d4-abogkiF971BXXS5AZL5-4k` |
| Android SDK | 37 (API 36 or newer is accepted) |
| Page size | 4096 bytes |
| Root method | CVE-2026-99491 through Shizuku shell UID 2000 |

The bundled offset profile is `F971BXXS5AZL5.profile`, imported from 1Root-S26
commit `54a22eb395aadbf1db9cc1f9b8f6954deda2f578`. Upstream marks it `tested=0`;
this fork validated it on `SM-F971B` with three successful runs, so the profile
records `tested=1` and
[`provenance.json`](../app/src/main/assets/cve99491/provenance.json) carries the
same validation record.

## What is checked before a run

1. Model and codename pair: `SM-F971B` **and** `h8q`.
2. The kernel resolves to a bundled CVE profile: the full uname must be
   `6.12.58-android16-6-…-p3cde1d4-…-4k`, or a later `SM-F971B` build on that
   exact kernel line and prebuilt id. Staging then rewrites only the `release=`
   line to the running uname; the offsets are copied unchanged.
3. Samsung, `aarch64`, `arm64-v8a`, 4096-byte pages, API 36 or newer, and a
   non-empty firmware incremental.
4. Shizuku is running as shell UID 2000 through wireless debugging.

Anything else is refused before the exploit starts:

- `SM-F971U`, `SM-F971U1`, `SM-F971W`, `SM-F976B` and every other Fold or Galaxy
  model, even on the same kernel image.
- A different GKI prebuilt, a different kernel line (for example 6.12.69), a
  16 KB kernel, or a missing firmware incremental.
- A DirtyFrag payload, including one listed by an external source: this port is
  CVE-2026-99491 only.

## Running root

1. Full reboot.
2. Start Shizuku through **wireless debugging** (shell, not root) and grant Root
   My Galaxy Fold8 permission.
3. Select the backend under **Settings → Root Management → KernelSU flavour**.
4. Start the run from Home and wait for the result.
5. Confirm the backend reports **Working** in its manager, then grant this app
   superuser access so post-root and recovery actions can run.

Root is temporary. A failed, frozen or uncertain attempt requires a full reboot
before another try, and one backend per boot.

## SusFS

SusFS is enabled for testing on `SM-F971B` with the bundled `F971BXXS5AZL5`
(`p3cde1d4`) kernel. The shared guard module and loader are unchanged from the
upstream bundle: the loader patches the kernel-required vermagic and resolves the
module's kernel imports from `/proc/kallsyms`. On `F971BXXS5AZL5` every imported
symbol exists, `kptr_restrict` is `0`, `dmesg_restrict` is `0`, and the module
signature is not enforced.

First activation is confirmed (1.5.7-fold8.1 development build): the module
loaded and reported `v2.4.0`, with the LSM/sysfs hooks armed and the supercall
available through its kprobe fallback. The module hides its own symbols, so an
empty `kallsyms | grep susfs_guard` and `lsmod` is expected; check
`/sys/module/susfs_guard_lkm` as root instead. Reboot re-activation and the
hiding features are still being validated.

Steps:

1. Root first and confirm the backend reports **Working**.
2. Grant Root My Galaxy Fold8 superuser access in the manager.
3. Turn the SusFS switch on **after** root is live: activation needs a root
   shell. The switch also arms activation for the next successful root run.
4. Accept only a live report (`version 2.x`, a variant, all nine required
   features). Repeat after a full reboot to confirm it restores.

Rollback: the module is loaded at runtime and is not part of the boot image, so
a full reboot returns to a clean kernel. If activation fails, keep the report and
`dmesg | tail -50`; do not retry in the same boot.

## 16 KB page size and the install dialog

The Fold8 runs **4 KB pages**, and this port is built for that. Some bundled
upstream tool binaries (the M3Q/AZHL helpers and the SusFS loader/status tools)
keep their original 4 KB ELF alignment; newly built libraries (CMake output,
`libcve43499root.so` on its next rebuild) use 16 KB-aligned segments. Android
shows its "App Compatibility / isn't 16 KB compatible" dialog for **debuggable**
installs only, so install `assembleFold8` (non-debuggable) and the dialog does
not appear. On a 4 KB device it is informational either way. Installing that APK
over an earlier debug build from another key needs one uninstall; the CI
workflow caches its debug keystore so later runs share a signature.

## Application identity

The APK keeps the application ID `dev.experimental.azhlroot` even though the
display name is Root My Galaxy Fold8. The bundled DFRoot bridge runs the staged
`ksud` from that package's device-protected data directory, so moving the ID
requires rebuilding and re-pinning the five bridges in the exploit payload.
