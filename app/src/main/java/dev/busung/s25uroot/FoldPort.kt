package dev.busung.s25uroot

/**
 * Galaxy Z Fold8 eligibility for the CVE-2026-99491 route only.
 *
 * This fork enables the Fold8 identities that ship the 6.12.58 `p3cde1d4` GKI
 * image: `SM-F971B` / `SM-F971U` / `SM-F971U1` and `SM-F976B`, all on
 * `Build.DEVICE` `h8q`. Upstream's `F971BXXS5AZL5`, `F971USQS5AZL7` and
 * `F976BXXS5AZL5` profiles carry byte-identical offsets and link-time symbol
 * tables, so one validated profile set serves every enabled build. Only
 * `F971BXXS5AZL5` has RMGU device evidence (3/3 runs); the others are bundled
 * as `tested=0`. DirtyFrag has never been exercised on this kernel line, so
 * nothing is shared by model name and [DfCatalog] only generates the CVE
 * payload for this port.
 *
 * The kernel release is the real gate: an eligible identity additionally has to
 * resolve to a bundled CVE profile, which keeps an unknown Fold prebuilt on the
 * refusal path instead of a failed run.
 */
internal object FoldPort {
    /** Enabled Fold8 models and the `Build.DEVICE` codename recorded for each. */
    private val tierCodenames = mapOf(
        "971B" to setOf("h8q"),
        "971U" to setOf("h8q"),
        "971U1" to setOf("h8q"),
        "976B" to setOf("h8q"),
    )
    // Includes the dual-SIM name Samsung reports for the same model.
    private val tierPattern = Regex("SM-F(971B|971U1?|976B)(?:/DS)?", RegexOption.IGNORE_CASE)
    private val kernelPattern = Regex("6\\.12\\.\\d+-android16-\\d+(?:-\\S+)?")

    private fun expectedCodenames(model: String): Set<String>? =
        tierPattern.matchEntire(model)?.groupValues?.get(1)?.uppercase()?.let { tierCodenames[it] }

    /** Recognizes the enabled Fold model from its name alone. */
    fun isTargetDevice(snapshot: DeviceSnapshot): Boolean =
        expectedCodenames(snapshot.model) != null

    private fun supportsIdentity(
        model: String, device: String, incremental: String, kernelRelease: String,
        sdk: Int, abi: String, pageSize: Long,
    ): Boolean = expectedCodenames(model)?.any { it.equals(device, ignoreCase = true) } == true &&
        incremental.isNotBlank() && sdk >= 36 && abi == "arm64-v8a" &&
        pageSize == 4096L && kernelPattern.matches(kernelRelease) &&
        Cve99491Catalog.forKernel(kernelRelease) != null

    fun supports(firmware: FirmwareRequirement): Boolean = firmware != AzhlPort.identity &&
        supportsIdentity(firmware.model, firmware.device, firmware.incremental,
            firmware.kernelRelease, firmware.sdk, firmware.abi, firmware.pageSize)

    fun matches(snapshot: DeviceSnapshot): Boolean =
        snapshot.manufacturer.equals("samsung", ignoreCase = true) && snapshot.machine == "aarch64" &&
            !AzhlPort.identity.matches(snapshot) &&
            supportsIdentity(snapshot.model, snapshot.device, snapshot.incremental,
                snapshot.kernelRelease, snapshot.sdk, snapshot.abi, snapshot.pageSize)

    /** Bind every generated profile, cache and retry to the complete observed identity. */
    fun firmwareFor(snapshot: DeviceSnapshot): FirmwareRequirement? = if (!matches(snapshot)) null else
        FirmwareRequirement(snapshot.model, snapshot.device, snapshot.incremental,
            snapshot.kernelRelease, snapshot.sdk, snapshot.abi, snapshot.pageSize)

    fun identityRefusal(snapshot: DeviceSnapshot): String? = if (matches(snapshot)) null else
        "CVE-2026-99491 requires a Samsung Galaxy Z Fold8 (SM-F971B, SM-F971U, SM-F971U1 " +
            "or SM-F976B, Build.DEVICE h8q) running a bundled 6.12.58 / p3cde1d4 kernel " +
            "such as F971BXXS5AZL5, F971USQS5AZL7 or F976BXXS5AZL5, ARM64 with " +
            "4 KB pages, Android API 36 or newer and a non-empty firmware ID. " +
            "SM-F971W and other Fold or Galaxy models are not enabled in this fork."
}

/**
 * Every identity this fork can root: the S26 family (DirtyFrag and the CVE
 * route) plus the Galaxy Z Fold8 family (CVE only).
 *
 * The narrower ports stay the authority for what each method may do; this only
 * answers "may this app try on this phone" for the shared gates (install
 * refusal, profile generation, bundled-payload matching).
 */
internal object RootPort {
    fun isTargetDevice(snapshot: DeviceSnapshot): Boolean =
        DfPort.isTargetDevice(snapshot) || FoldPort.isTargetDevice(snapshot)

    fun supports(firmware: FirmwareRequirement): Boolean =
        DfPort.supports(firmware) || FoldPort.supports(firmware)

    fun matches(snapshot: DeviceSnapshot): Boolean =
        DfPort.matches(snapshot) || FoldPort.matches(snapshot)

    fun firmwareFor(snapshot: DeviceSnapshot): FirmwareRequirement? =
        DfPort.firmwareFor(snapshot) ?: FoldPort.firmwareFor(snapshot)

    fun identityRefusal(snapshot: DeviceSnapshot): String? = if (matches(snapshot)) null
    else listOfNotNull(DfPort.identityRefusal(snapshot), FoldPort.identityRefusal(snapshot))
        .joinToString("\n")
}
