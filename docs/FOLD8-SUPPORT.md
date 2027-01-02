# Galaxy Z Fold8 support

**Root My Galaxy Fold8** enables every Fold8 build that ships the 6.12.58
`p3cde1d4` GKI image:

| Phone | Model | `Build.DEVICE` | Firmware | `uname -r` | Status |
|---|---|---|---|---|---|
| Galaxy Z Fold8 | `SM-F971B` (dual-SIM units report `SM-F971B/DS`) | `h8q` | `F971BXXS5AZL5` | `6.12.58-android16-6-p3cde1d4-abogkiF971BXXS5AZL5-4k` | **Validated** · `tested=1` |
| Galaxy Z Fold8 (US) | `SM-F971U` | `h8q` | `F971USQS5AZL7` | `6.12.58-android16-6-p3cde1d4-abogkiF971USQS5AZL7-4k` | **Untested** · `tested=0` |
| Galaxy Z Fold8 (US unlocked) | `SM-F971U1` | `h8q` | `F971U1UES5AZL7` | `6.12.58-android16-6-p3cde1d4-abogkiF971USQS5AZL7-4k` (US kernel) | **Untested** · `tested=0` |
| Galaxy Z Fold8 | `SM-F976B` | `h8q` | `F976BXXS5AZL5` | `6.12.58-android16-6-p3cde1d4-abogkiF976BXXS5AZL5-4k` | **Untested** · `tested=0` |

| Field | Value |
|---|---|
| Android SDK | 37 (API 36 or newer is accepted) |
| Page size | 4096 bytes |
| Root method | CVE-2026-99491 through Shizuku shell UID 2000 |

The three offset profiles are imported from 1Root-S26: `F971BXXS5AZL5` from
commit `54a22eb395aadbf1db9cc1f9b8f6954deda2f578`, `F971USQS5AZL7` and
`F976BXXS5AZL5` from commit `a640b53290440d954a99ce591cc417df1621d27e`
(`app/assets/99491-profiles/`). Upstream marks all three as shipped evidence for
some device; this fork records its own:

- `F971BXXS5AZL5` was validated on `SM-F971B` with three successful runs, so the
  bundled file records `tested=1`.
- `F971USQS5AZL7` and `F976BXXS5AZL5` are bundled as `tested=0`: RMGU has no
  device evidence for them, and `F976BXXS5AZL5.profile` is upstream's file with
  only its `tested=` line lowered.
- [`provenance.json`](../app/src/main/assets/cve99491/provenance.json) carries
  every source, hash and validation record.

## Why one profile set covers four models

`F971BXXS5AZL5`, `F971USQS5AZL7` and `F976BXXS5AZL5` are the same kernel image:
the upstream `.ko-syms.txt` files are identical in all 251 link-time symbols and
differ only in their `# kernel_release:` header, and the three profiles differ
only in the `release=` line and the `tested=` flag. The builds therefore share
one set of offsets, and each model is bound to its own `uname -r` before use.
`SM-F971U1` has no offsets file of its own, exactly like `SM-S948U1` on the S26
side: it reports `F971U1UES5AZL7` while running the `abogkiF971USQS5AZL7`
kernel, so the exact uname selects that profile and the app rewrites only the
`release=` line to the running uname.

Because the offsets were validated on `SM-F971B` hardware, the other three
models are enabled but `tested=0`. Please report the result with the firmware
id and `uname -r` if you root one of them; the profile records are updated from
device evidence, not from a model name.

## What is checked before a run

1. Model and codename pair: `SM-F971B`, `SM-F971U`, `SM-F971U1` or `SM-F976B`
   **and** `h8q`. The codename is recorded from the validated `SM-F971B`; the
   other three builds ship the same kernel image, so they are accepted on that
   platform record. A Fold model reporting another codename is refused instead
   of being given these offsets — report it and the record is extended.
2. The kernel resolves to a bundled CVE profile: the full uname must be
   `6.12.58-android16-6-…-p3cde1d4-…-4k`, or a later Fold8 build on that exact
   kernel line and prebuilt id. Staging then rewrites only the `release=` line
   to the running uname; the offsets are copied unchanged.
3. Samsung, `aarch64`, `arm64-v8a`, 4096-byte pages, API 36 or newer, and a
   non-empty firmware incremental.
4. Shizuku is running as shell UID 2000 through wireless debugging.

Anything else is refused before the exploit starts:

- `SM-F971W` and every other Fold or Galaxy model, even on the same kernel
  image, and any Fold model reporting a codename other than `h8q`.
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

SusFS is enabled for testing on the Fold8 family: `SM-F971B`, `SM-F971U`,
`SM-F971U1` and `SM-F976B` with a bundled `p3cde1d4` kernel
(`F971BXXS5AZL5`, `F971USQS5AZL7` or `F976BXXS5AZL5`). The shared guard module
and loader are unchanged from the upstream bundle: the loader patches the
kernel-required vermagic and resolves the module's kernel imports from
`/proc/kallsyms`. On `F971BXXS5AZL5` every imported symbol exists,
`kptr_restrict` is `0`, `dmesg_restrict` is `0`, and the module signature is not
enforced. The activation below was recorded on `SM-F971B`; the other three
models run the same kernel image but are unvalidated (`tested=0`).

First activation is confirmed (1.5.7-fold8 development build): the module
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
