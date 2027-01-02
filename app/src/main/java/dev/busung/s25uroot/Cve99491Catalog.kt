package dev.busung.s25uroot

import android.content.Context
import android.system.Os
import java.io.File
import java.security.MessageDigest

/** CVE-2026-99491 profiles imported from 1Root-S26 v1.2.
 *
 * An exact uname uses that profile, whatever firmware incremental the
 * device reports (SM-S948U1 reports S948U1UES7BZL5 on the USQS7BZL5 kernel).
 * Any other uname in the same kernel line with the same GKI prebuilt id shares
 * that prebuilt's offsets (the S26 family at 6.12.69, the Fold8 profiles at
 * 6.12.58). Staging rewrites only the `release=` line so the native check still
 * sees the running kernel. A different prebuilt - or the same prebuilt id on a
 * different kernel version - is refused rather than given these offsets.
 */
internal object Cve99491Catalog {
    const val EXPLOIT_ASSET = "asset://cve99491/exploit"
    const val EXPLOIT_SIZE = 546096L
    const val EXPLOIT_SHA256 = "947b77751b20fc269e1ebc968c2b1edf795554939b0e453d8e4bd35aea538f31"
    const val PROFILE_FILE_NAME = "cve99491.profile"

    val route = ExploitRoutePolicy(
        attempts = 1,
        attemptTimeoutSec = 900,
        p0OffsetCache = false,
        prefersShellTransport = true,
    )
    val exploitArtifact = RemoteArtifact(
        url = EXPLOIT_ASSET,
        size = EXPLOIT_SIZE,
        sha256 = EXPLOIT_SHA256,
    )

    data class RuntimeProfile(
        val build: String,
        val release: String,
        val sha256: String,
    ) {
        val asset: String get() = "cve99491/profiles/$build.profile"
    }

    private val profiles = listOf(
        RuntimeProfile(
            build = "S9480ZCU6BZL1",
            release = "6.12.69-android16-6-pbf4a183-abogkiS9480ZCU6BZL1-4k",
            sha256 = "241288432ca6531bef97114dce0a5f479b87bd413f34cc33ae1bb9dff3ee3cf4",
        ),
        RuntimeProfile(
            build = "S9480ZHS6BZL3",
            release = "6.12.69-android16-6-p89c1a0b-abogkiS9480ZHS6BZL3-4k",
            sha256 = "1140d884485e1d01b8cf346fdf8e2b9c3e4a3291f9235e1b85f83e3d53cbd6c3",
        ),
        RuntimeProfile(
            build = "S948BXXS7BZL3",
            release = "6.12.69-android16-6-p84ec37b-abogkiS948BXXS7BZL3-4k",
            sha256 = "a485cc6ffecc74e22827f9fd5fd819f67254422d745bbc8e979354c86ff00a73",
        ),
        RuntimeProfile(
            build = "S948BXXU7ZZLC",
            release = "6.12.69-android16-6-p79489ee-abogkiS948BXXU7ZZLC-4k",
            sha256 = "f1bb2a07a5af7e03739b1c2ea5f722bf9520816f916d1bdce2f132bfc64e60f0",
        ),
        RuntimeProfile(
            build = "S948USQS7BZL5",
            release = "6.12.69-android16-6-p84ec37b-abogkiS948USQS7BZL5-4k",
            sha256 = "fee22e78445ef0503e611ba69d9922cf1f58d97b4467df8f5122fbaf165953e6",
        ),
        RuntimeProfile(
            build = "S948USQU7ZZLC",
            release = "6.12.69-android16-6-p79489ee-abogkiS948USQU7ZZLC-4k",
            sha256 = "df628e361b707c4f86936bcb1df57e16f4ac67f367268f798d87b7c2cd2f37f0",
        ),
        // Exynos upstream candidates. S947BXXU7ZZLC offsets are also
        // validated on SM-S942N; the canonical S947 build remains untested.
        RuntimeProfile(
            build = "S942BXXS7BZL3",
            release = "6.12.69-android16-6-pc8e829d-abogkiS942BXXS7BZL3-4k",
            sha256 = "32b7d80bb8423cd75576ae0ffb75b39be7ff1d27dc58b146c9ff2446e0a5e986",
        ),
        RuntimeProfile(
            build = "S947BXXU7ZZLC",
            release = "6.12.69-android16-6-pef2bbf9-abogkiS947BXXU7ZZLC-4k",
            sha256 = "339fd75c62cb010ccbdd4d484581de8611720a4c01a6619e50eb23848784d340",
        ),
        // Galaxy Z Fold8 (SM-F971B, Build.DEVICE h8q) from 1Root-S26
        // 54a22eb/app/assets/99491-profiles. Upstream says tested=0; RMGU
        // validated this exact profile on SM-F971B with three successful runs.
        RuntimeProfile(
            build = "F971BXXS5AZL5",
            release = "6.12.58-android16-6-p3cde1d4-abogkiF971BXXS5AZL5-4k",
            sha256 = "ccd017de8b11db58de649cd1dc2897a7d92cecf5f98d8b1ff33f04dca01304d2",
        ),
        // The other two Fold8 builds ship the same 6.12.58 `p3cde1d4` image:
        // upstream F971USQS5AZL7 (SM-F971U) and F976BXXS5AZL5 (SM-F976B) bring
        // byte-identical offsets and link-time symbol tables. Neither has RMGU
        // device evidence yet, so both keep `tested=0`. SM-F971U1 has no offsets
        // file of its own: it reports F971U1UES5AZL7 on the
        // `abogkiF971USQS5AZL7` kernel and resolves here by exact uname.
        RuntimeProfile(
            build = "F971USQS5AZL7",
            release = "6.12.58-android16-6-p3cde1d4-abogkiF971USQS5AZL7-4k",
            sha256 = "445ca504fdfb72b520bddb54016bdf942f76954572cbf9ae29162ae003c99ec2",
        ),
        RuntimeProfile(
            build = "F976BXXS5AZL5",
            release = "6.12.58-android16-6-p3cde1d4-abogkiF976BXXS5AZL5-4k",
            sha256 = "a8e3f871a03e4ea51680d8c4bc4c0ce723a7dfa6a18c0eb8a00a4ea74ddfb5d7",
        ),
    )

    /**
     * `6.12.<patch>-android16-<n>-p<hex>-abogki…-4k`, capturing the kernel line
     * and the GKI prebuilt id together. Offsets are shared only when both match:
     * the S26 prebuilts are recorded at 6.12.69 while the Fold8 prebuilt is a
     * 6.12.58 image, and an identical prebuilt id on another kernel line is not
     * evidence that the offsets still hold.
     */
    private val releaseShape = Regex("^6\\.12\\.(\\d+)-android16-\\d+-p([0-9a-f]{7,16})-abogki\\S+-4k$")

    fun forKernel(release: String): RuntimeProfile? {
        profiles.singleOrNull { it.release == release }?.let { return it }
        val tag = gkiTag(release) ?: return null
        return profiles.firstOrNull { gkiTag(it.release) == tag }
    }

    fun profileFor(profile: TargetProfile): RuntimeProfile? {
        val firmware = profile.firmware ?: return null
        val runtime = forKernel(firmware.kernelRelease) ?: return null
        if (profile.routePolicy != route || profile.exploit != exploitArtifact) return null
        // The uname release is authoritative for these offsets. A device that
        // shares the canonical kernel image can report a different firmware
        // incremental: SM-S948U1 / S948U1UES7BZL5 runs the
        // abogkiS948USQS7BZL5 kernel (issue #97). Require only a non-blank
        // incremental plus the same kernel line and GKI prebuilt here;
        // DfCatalog.requireCurrent binds the exact observed device identity
        // before staging.
        val tag = gkiTag(firmware.kernelRelease)
        return runtime.takeIf {
            firmware.incremental.isNotBlank() && tag != null && tag == gkiTag(runtime.release)
        }
    }

    /**
     * Copy a canonical profile for a sibling uname on the same GKI prebuilt.
     * Every line except `release=` stays byte-for-byte, including offsets.
     */
    fun profileTextForDevice(canonicalText: String, canonicalRelease: String, deviceRelease: String): String {
        require(deviceRelease.length in 1..255) { "Kernel release does not fit the CVE profile" }
        require(deviceRelease.none { it == '\n' || it == '\r' || it == '=' || it.isWhitespace() }) {
            "Kernel release is not a single uname token"
        }
        val canonicalTag = gkiTag(canonicalRelease)
        require(canonicalTag != null && canonicalTag == gkiTag(deviceRelease)) {
            "Refusing to reuse CVE offsets on a different kernel line or GKI prebuilt"
        }
        var replaced = 0
        val updated = canonicalText.split('\n').map { line ->
            val normalized = line.removeSuffix("\r")
            if (normalized == "release=$canonicalRelease") {
                replaced += 1
                "release=$deviceRelease"
            } else {
                line
            }
        }
        require(replaced == 1) { "CVE profile must contain exactly one release line" }
        return updated.joinToString("\n")
    }

    private fun gkiTag(release: String): String? = releaseShape.matchEntire(release)
        ?.let { "6.12.${it.groupValues[1]}/${it.groupValues[2]}" }

    /** Stage both immutable inputs beside DfCatalog's selected daemon. */
    fun stage(context: Context, profile: TargetProfile, onProgress: (String) -> Unit): File {
        val runtime = requireNotNull(profileFor(profile)) {
            "The selected CVE-2026-99491 profile does not match this kernel"
        }
        val liveRelease = requireNotNull(profile.firmware?.kernelRelease)
        val directory = requireNotNull(context.createDeviceProtectedStorageContext().filesDir.parentFile)
        check(directory.isDirectory || directory.mkdirs())
        val exploit = stageAsset(
            context = context,
            asset = "cve99491/exploit",
            target = File(directory, "cve99491"),
            expectedSize = EXPLOIT_SIZE,
            expectedSha256 = EXPLOIT_SHA256,
            mode = 0b111101101,
        )
        require(exploit.canExecute()) { "Staged CVE-2026-99491 exploit is not executable" }
        stageAsset(
            context = context,
            asset = runtime.asset,
            target = File(directory, PROFILE_FILE_NAME),
            expectedSize = null,
            expectedSha256 = runtime.sha256,
            mode = 0b110100100,
            afterVerified = if (liveRelease == runtime.release) null else { temporary ->
                temporary.writeText(profileTextForDevice(temporary.readText(), runtime.release, liveRelease))
            },
        )
        onProgress(
            if (liveRelease == runtime.release) "Verified CVE-2026-99491: exploit and ${runtime.build} profile"
            else "Verified CVE-2026-99491: exploit and ${runtime.build} offsets for $liveRelease",
        )
        return exploit
    }

    private fun stageAsset(
        context: Context,
        asset: String,
        target: File,
        expectedSize: Long?,
        expectedSha256: String,
        mode: Int,
        afterVerified: ((File) -> Unit)? = null,
    ): File {
        val temporary = File.createTempFile("stage-99491-", ".tmp", target.parentFile)
        try {
            val digest = MessageDigest.getInstance("SHA-256")
            var size = 0L
            context.assets.open(asset).use { source ->
                temporary.outputStream().use { output ->
                    val buffer = ByteArray(65536)
                    while (true) {
                        val count = source.read(buffer)
                        if (count < 0) break
                        size += count
                        if (expectedSize != null) require(size <= expectedSize) {
                            "Bundled CVE-2026-99491 asset exceeds its declared size"
                        }
                        digest.update(buffer, 0, count)
                        output.write(buffer, 0, count)
                    }
                    output.fd.sync()
                }
            }
            require((expectedSize == null || size == expectedSize) && digest.digest().toHex() == expectedSha256) {
                "Bundled CVE-2026-99491 asset checksum or size mismatch: $asset"
            }
            afterVerified?.invoke(temporary)
            if (afterVerified != null) {
                java.io.FileOutputStream(temporary, true).use { it.fd.sync() }
            }
            Os.chmod(temporary.absolutePath, mode)
            Os.rename(temporary.absolutePath, target.absolutePath)
            return target
        } finally {
            temporary.delete()
        }
    }
}
