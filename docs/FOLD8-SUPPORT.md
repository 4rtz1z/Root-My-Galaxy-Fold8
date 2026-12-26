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

SusFS is not enabled for the Fold8 yet. The shared module and loader already
detect Samsung 6.12 kernels, but the allowlist does not include `SM-F971B` and no
device activation has been recorded. Enabling it needs the native bundle built
and verified against this kernel, a device run proving the live SusFS API, and
the allowlist and documentation updated together.

## Application identity

The APK keeps the application ID `dev.experimental.azhlroot` even though the
display name is Root My Galaxy Fold8. The bundled DFRoot bridge runs the staged
`ksud` from that package's device-protected data directory, so moving the ID
requires rebuilding and re-pinning the five bridges in the exploit payload.
