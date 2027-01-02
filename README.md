<div align="center">

<img src="docs/assets/app-icon.png" width="104" alt="Root My Galaxy Fold8 app icon" />

# Root My Galaxy Fold8

**Temporary root for the Samsung Galaxy Z Fold8 (`SM-F971B`, `SM-F971U`, `SM-F971U1` and `SM-F976B`).**

![Android 16+](docs/assets/readme/android.svg?v=2)
![Galaxy Z Fold8](docs/assets/readme/device.svg?v=1)
[![Apache 2.0 license](docs/assets/readme/license.svg?v=2)](LICENSE)
[![Repository checks](docs/assets/readme/repository-checks.svg?v=2)](https://github.com/4rtz1z/Root-My-Galaxy-Fold8/actions/workflows/repository-checks.yml)

[![Download](docs/assets/readme/download.svg?v=3)](https://github.com/4rtz1z/Root-My-Galaxy-Fold8/releases/latest)

[![Device guide](docs/assets/readme/documentation.svg?v=2)](docs/FOLD8-SUPPORT.md) &ensp;
[![Report an issue](docs/assets/readme/issue.svg?v=2)](https://github.com/4rtz1z/Root-My-Galaxy-Fold8/issues/new)
&ensp; [![Contributing](docs/assets/readme/contributing.svg?v=2)](CONTRIBUTING.md)

</div>

> [!CAUTION]
> A root attempt can freeze or reboot the phone. Begin from a full reboot and
> reboot again after a failed or uncertain attempt. Keep a backup of important data.

Root is temporary and is lost after a full reboot. Activate it again through the
app, or enable the optional root-on-boot setting.

## Credits and upstream

This fork exists because of work published by other people. Keep these notices
with any redistribution:

- **[xorpix / Root My Galaxy Ultra](https://github.com/xorpix/Root-My-Galaxy-Ultra)**
  — the application foundation this fork is taken from: backend bridge, manager
  integration, recovery actions and the bundled DFRoot bridges.
- **[jonrazta89 / 1Root-S26](https://github.com/jonrazta89/1Root-S26)** — the
  CVE-2026-99491 runnable port and the runtime profile format; the
  `F971BXXS5AZL5` offset profile is imported from commit
  [`54a22eb`](https://github.com/jonrazta89/1Root-S26/tree/54a22eb395aadbf1db9cc1f9b8f6954deda2f578/app/assets/99491-profiles),
  and `F971USQS5AZL7` / `F976BXXS5AZL5` from commit
  [`a640b53`](https://github.com/jonrazta89/1Root-S26/tree/a640b53290440d954a99ce591cc417df1621d27e/app/assets/99491-profiles)
  (MIT). The exploit sources are pinned from `v1.2`
  (`a569e377eaa0f7a361e12bfc75b4311d35ae624f`).
- **woshigenm** — original CVE-2026-99491 research and proof of concept.
- **gsmchen** — the Samsung proof of concept credited by 1Root-S26.
- **[BuSung-dev / Root My Galaxy](https://github.com/BuSung-dev/Root-My-Galaxy)**
  and **[rushiranpise / Root My Galaxy Next](https://github.com/rushiranpise/Root-My-Galaxy-Next)**
  — the original application lineage.
- **[diabl0w / DFRoot](https://github.com/diabl0w/DFRoot)** — the kernel-module
  bridge this app loads to start the selected root backend.
- **KernelSU, KernelSU-Next, BakaSU, KowSU and SukiSU Nova contributors** — the
  five root backends, including their Samsung compatibility patches.
- **SusFS contributors** — the shared module and its Samsung source work.

Third-party components keep their own licenses; see
[`native/azhl/NOTICE`](native/azhl/NOTICE),
[`app/src/main/cpp/cve99491/ORIGIN.md`](app/src/main/cpp/cve99491/ORIGIN.md),
[`app/src/main/cpp/dirtyfrag/DF_ORIGIN.md`](app/src/main/cpp/dirtyfrag/DF_ORIGIN.md)
and [`backends/README.md`](backends/README.md).

<a id="release-channels"></a>

## Releases

- **1.5.7-fold8** is the first stable fork release: upstream `1.5.7` plus the
  validated Galaxy Z Fold8 port. Download the signed APK from
  [Releases](https://github.com/4rtz1z/Root-My-Galaxy-Fold8/releases/latest).
- CI builds appear as prereleases or Actions artifacts. They use the same
  package and, when the signing secrets are configured, the same release key.

<a id="device-support"></a>

## Supported devices

Only `SM-F971B` has device evidence in this fork. The other three rows ship the
same Fold8 kernel image and are bundled as **untested**: they are enabled, but
no RMGU run has been recorded on those models yet.

| Phone | Model | Codename | Firmware | Kernel | Root method | Status |
|---|---|---|---|---|---|---|
| Galaxy Z Fold8 | `SM-F971B` (dual-SIM units report `SM-F971B/DS`) | `h8q` | `F971BXXS5AZL5` | `6.12.58-android16-6-p3cde1d4-abogkiF971BXXS5AZL5-4k` | CVE-2026-99491 | **Validated** · `tested=1` (3/3 runs) |
| Galaxy Z Fold8 (US) | `SM-F971U` | `h8q` | `F971USQS5AZL7` | `6.12.58-android16-6-p3cde1d4-abogkiF971USQS5AZL7-4k` | CVE-2026-99491 | **Untested** · `tested=0` |
| Galaxy Z Fold8 (US unlocked) | `SM-F971U1` | `h8q` | `F971U1UES5AZL7` | `6.12.58-android16-6-p3cde1d4-abogkiF971USQS5AZL7-4k` (US kernel) | CVE-2026-99491 | **Untested** · `tested=0` |
| Galaxy Z Fold8 | `SM-F976B` | `h8q` | `F976BXXS5AZL5` | `6.12.58-android16-6-p3cde1d4-abogkiF976BXXS5AZL5-4k` | CVE-2026-99491 | **Untested** · `tested=0` |

`SM-F971W` and every other Fold or Galaxy model are **not** supported, even on
the same kernel image.

The Fold8 uses **4 KB pages**. Install the non-debuggable `fold8` build: Android
shows its 16 KB page-size compatibility dialog for debuggable installs, because
some bundled upstream tool binaries keep their original 4 KB alignment. That
dialog is informational on this device; it does not affect root.

The three firmware builds share one kernel image and one set of offsets: the
upstream `.ko-syms.txt` files match in all 251 link-time symbols and differ only
in their `# kernel_release:` header. The offsets were validated on `SM-F971B`
with three successful runs on `F971BXXS5AZL5` (3/3), so that profile records
`tested=1`. `F971USQS5AZL7` and `F976BXXS5AZL5` reuse those offsets and record
`tested=0`. Untested means exactly that: an unexpected result there is a bug
report to open, not a surprise.
[`provenance.json`](app/src/main/assets/cve99491/provenance.json) records each
source, hash and validation.

Requirements:

| Field | Requirement |
|---|---|
| Manufacturer | Samsung |
| Model / codename | `SM-F971B`, `SM-F971U`, `SM-F971U1` or `SM-F976B` / `h8q` |
| Architecture / ABI | aarch64 / `arm64-v8a` |
| Page size | 4096 bytes |
| Android SDK | API 36 or newer (validated on API 37) |
| Kernel | `android16` / Linux `6.12` with the bundled `p3cde1d4` prebuilt |
| Shizuku | Required, started as shell UID 2000 through wireless debugging |

`SM-F971W` and every other Fold or Galaxy model are refused even when they share
the same kernel image, as is a Fold model reporting a codename other than
`h8q`; no firmware update is assumed to be compatible. See the
**[device guide](docs/FOLD8-SUPPORT.md)** for the exact identity checks.

<a id="getting-started"></a>

## Getting started

1. Install the APK from this repository's releases or a GitHub Actions build.
2. Check the model and kernel shown on Home against the table above.
3. Choose a backend under **Settings → Root Management → KernelSU flavour**.
4. Start from a full reboot, then start **Shizuku through wireless debugging**
   (shell UID 2000) and grant Root My Galaxy Fold8 permission to use it.
5. Start the root run from Home.
6. Open the matching manager and confirm the backend reports **Working**. Grant
   Root My Galaxy Fold8 superuser access when requested so its post-root and
   recovery actions can run.

A failed, frozen or uncertain attempt needs a full reboot before another try.
Do not retry in the same boot, and never force a profile onto a different
kernel.

<a id="backends"></a>

## Backends and manager apps

The APK bundles these five driver/daemon pairs. Use one backend per boot and
fully reboot before switching.

| Backend | Driver / UAPI | Manager sources |
|---|---|---|
| KernelSU | `32778 / 7` | [Manager APK (ZIP)](https://nightly.link/tiann/KernelSU/actions/runs/51957293983/manager.zip) · [Official build](https://github.com/tiann/KernelSU/actions/runs/51957293983) |
| KernelSU-Next | `33769 / 7` | [Manager APK (ZIP)](https://nightly.link/KernelSU-Next/KernelSU-Next/actions/runs/51958879144/manager.zip) · [Official build](https://github.com/KernelSU-Next/KernelSU-Next/actions/runs/51958879144) |
| BakaSU | `35353 / 7` | [Manager APKs (ZIP)](https://nightly.link/Baka-SU/BakaSU/actions/runs/51916724429/Manager-release.zip) · [Official build](https://github.com/Baka-SU/BakaSU/actions/runs/51916724429) |
| KowSU | `32805 / 7` | [Manager APK (ZIP)](https://nightly.link/KOWX712/KernelSU/actions/runs/50653182071/manager.zip) · [Official build](https://github.com/KOWX712/KernelSU/actions/runs/50653182071) |
| SukiSU Nova | `35204 / 7` | [Manager APK](https://codeberg.org/zako_nya/SukiSU/releases/download/manager-ci/SukiSU_Nova_v3.0.0-r1_35201-arm64-v8a-release.apk) · [Official build](https://codeberg.org/zako_nya/SukiSU/releases/tag/manager-ci) |

Download the ZIP, extract it, and install the APK. For BakaSU choose the APK
ending in `-arm64-v8a-release.apk`. Use a manager whose UAPI matches the table;
a release number alone does not establish compatibility. A manager update does
not replace the loaded driver.


<a id="susfs"></a>

## SusFS

SusFS is **enabled for testing on the Fold8 family** (`SM-F971B`, `SM-F971U`,
`SM-F971U1`, `SM-F976B`) with a bundled `F971BXXS5AZL5` / `F971USQS5AZL7` /
`F976BXXS5AZL5` `p3cde1d4` kernel. The shared module is the same one the S26
port ships; its loader resolves the kernel symbols at runtime, and every symbol
this build imports exists on the Fold8 kernel. Activation was recorded on
`SM-F971B`; the other three models are unvalidated (`tested=0`), so the option
stays experimental.

Use it only after root is confirmed working: grant Root My Galaxy Fold8
superuser access in the selected manager, open **Settings → SusFS**, and
activate. A failed activation cannot touch the boot image; fully reboot to
return to a clean kernel state. Capture the activation report and
`dmesg | tail -50` if it fails.

<a id="settings"></a>

## Settings and recovery

| Setting | Purpose |
|---|---|
| Disable KSU modules | Start with modules disabled when investigating a module problem. |
| Reset all root state before loading | Destructive recovery option: clears installed and pending module state before loading. Leave it off for normal rooting. |
| Protect image partitions | Enabled by default. Requests read-only protection for image partitions after root. |
| Recovery Management | Module reload and framework/reboot actions for an already rooted session. A framework restart does not replace the full reboot required for a fresh attempt or backend change. |
| Keep Odin reachable | Helps keep Download Mode available with a screen lock. [Setup guide](docs/d2-fix.md). |
| Root on boot | Optional automation. Establish a working manual setup first; Android background-service limits and Shizuku availability can prevent automatic startup. |
| Shizuku start token | Optional; only for Shizuku builds that support authenticated start requests. Leave it unset for ordinary manual startup. |

Root before first unlock is not available: this root method needs a live
shell-domain Shizuku service, which does not exist at the lock screen.

<a id="troubleshooting"></a>

## Troubleshooting

| Symptom | What to check |
|---|---|
| Unsupported device or kernel | The model must be `SM-F971B`, `SM-F971U`, `SM-F971U1` or `SM-F976B` on `h8q` with a bundled `p3cde1d4` kernel. Include the firmware and `uname -r` in any report. |
| Shizuku is refused | Start Shizuku through wireless debugging so it runs as shell UID 2000; a root-started Shizuku service is not accepted. |
| Failed attempt, freeze or reboot | Fully reboot before trying again. Keep the failed run log; repeated retries in one boot are not a recovery method. |
| Root works, but a module does not | Check the module's requirements and the manager logs. Successful root does not confirm that every module initialized. |
| Manager works, but this app's root actions fail | Grant Root My Galaxy Fold8 superuser permission in the selected manager. |
| Root disappears after reboot | This is temporary root. Run the app again or configure Root on boot. |
| “Invalid auth token” from Shizuku | Delete the saved start token if unused, or replace it with the token supplied by your Shizuku build. |

Include the app build number and full `uname -r`. **History** contains individual
runs and **Logs** contains general diagnostics. Remove device identifiers and
tokens before sharing logs publicly.

<a id="build"></a>

## Build from source

Requirements: JDK 21 or 25, Android SDK Platform 37 (`platforms;android-37.0`),
Build Tools 36.0.0, NDK 28.2.13676358, CMake 3.22.1 and the checked-in Gradle
wrapper. Bundled backend binaries are already present, so a normal APK build does
not rebuild the drivers.

Windows / PowerShell:

```powershell
git clone https://github.com/4rtz1z/Root-My-Galaxy-Fold8.git
cd Root-My-Galaxy-Fold8
# local.properties: sdk.dir=C:/Users/YOUR_USER/AppData/Local/Android/Sdk
.\gradlew.bat :app:assembleFold8
```

Linux / macOS:

```sh
sh ./gradlew :app:assembleFold8
```

`assembleFold8` produces a **non-debuggable** APK. Use it on the phone:
debuggable installs trigger Android's 16 KB page-size compatibility dialog
(informational on the Fold8's 4 KB pages). To debug a build, use
`assembleDebug`. A release build (`assembleRelease`) needs `KEYSTORE_FILE`,
`KEYSTORE_PASSWORD`, `KEY_ALIAS` and `KEY_PASSWORD`, or the ignored
`keystore/keystore.properties`; the `fold8` build type uses that key when it is
configured and the local debug key otherwise.

The `fold8` APK is signed with a different key than an earlier debug install
from another machine or CI run, so one uninstall may be needed before installing
it. The CI workflow caches its debug keystore, so later runs of that workflow
share one signature.

Release signing uses a PKCS12 keystore supplied through the four secrets above;
the Release Build workflow validates them before compiling.

The APK keeps the application ID `dev.experimental.azhlroot` because the bundled
DFRoot bridge contains that package's device-protected data path; changing the ID
requires rebuilding and re-pinning those bridges, which this fork does not do.

### Automatic builds

- `.github/workflows/fold8-build.yml` builds a non-debuggable `fold8` APK
  artifact without signing secrets (also available through **Run workflow**).
- The upstream `CI Build` and `Release Build` workflows publish signed APKs when
  the four signing secrets above are configured.

<a id="credits"></a>

## License

The application repository carries the [Apache 2.0 license](LICENSE).
Third-party components retain their own terms; consult the provenance and notice
files linked under [Credits and upstream](#credits-and-upstream).

