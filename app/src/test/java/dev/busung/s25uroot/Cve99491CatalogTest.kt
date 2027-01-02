package dev.busung.s25uroot

import java.io.File
import org.junit.Assert.*
import org.junit.Test

class Cve99491CatalogTest {
    private fun catalog() = File("src/main/assets/df/catalog.json").readBytes()

    private val releases = mapOf(
        "S942BXXS7BZL3" to "6.12.69-android16-6-pc8e829d-abogkiS942BXXS7BZL3-4k",
        "S947BXXU7ZZLC" to "6.12.69-android16-6-pef2bbf9-abogkiS947BXXU7ZZLC-4k",
        "S9480ZCU6BZL1" to "6.12.69-android16-6-pbf4a183-abogkiS9480ZCU6BZL1-4k",
        "S948BXXS7BZL3" to "6.12.69-android16-6-p84ec37b-abogkiS948BXXS7BZL3-4k",
        "S948BXXU7ZZLC" to "6.12.69-android16-6-p79489ee-abogkiS948BXXU7ZZLC-4k",
        "S948USQS7BZL5" to "6.12.69-android16-6-p84ec37b-abogkiS948USQS7BZL5-4k",
        "S948USQU7ZZLC" to "6.12.69-android16-6-p79489ee-abogkiS948USQU7ZZLC-4k",
    )
    private val device = DeviceSnapshot(
        manufacturer = "samsung", model = "SM-S948B", device = "m3q",
        kernelRelease = "6.12.69-android16-6-test-regional-build-4k",
        kernelVersionInfo = "#1 SMP PREEMPT", machine = "aarch64",
        buildId = "test-display", fingerprint = "samsung/m3q",
        androidRelease = "17", sdk = 37, abi = "arm64-v8a", pageSize = 4096,
        incremental = "test-regional-firmware",
    )

    @Test fun profiledPrebuiltsDefaultToCveAndKeepDirtyFragAsAnAlternative() {
        releases.forEach { (build, release) ->
            val snapshot = device.copy(
                model = when {
                    build.startsWith("S942") -> "SM-S942B"
                    build.startsWith("S947") -> "SM-S947B"
                    build.startsWith("S948B") -> "SM-S948B"
                    build.startsWith("S948U") -> "SM-S948U"
                    else -> "SM-S9480"
                },
                device = when {
                    build.startsWith("S942") -> "m1s"
                    build.startsWith("S947") -> "m2s"
                    else -> "m3q"
                },
                incremental = build,
                kernelRelease = release,
            )
            val targets = DfCatalog.forDevice(catalog(), snapshot)
            assertEquals(DfCatalog.parse(catalog()).size + KernelSuFlavor.entries.size * 2, targets.size)
            KernelSuFlavor.entries.forEach { flavor ->
                val cve = targets.single { it.matches(snapshot) && it.flavor == flavor && DfCatalog.isCve99491Payload(it) }
                val dirty = targets.single { it.matches(snapshot) && it.flavor == flavor && DfCatalog.isDirtyFragPayload(it) }
                val selected = requireNotNull(targets.resolveFor(snapshot, flavor))
                assertEquals(cve, selected)
                assertNotEquals(cve.profileId, dirty.profileId)
                assertTrue(cve.profileId.startsWith("cve-s26-"))

                assertTrue(DfCatalog.isDfPayload(cve))
                assertEquals(Cve99491Catalog.route, cve.routePolicy)
                assertEquals(Cve99491Catalog.exploitArtifact, cve.exploit)
                assertEquals(build, Cve99491Catalog.profileFor(cve)?.build)
                assertTrue(cve.displayName.contains(build))
                assertFalse(cve.displayName.contains("dirtyfrag", ignoreCase = true))
                assertFalse(cve.displayName.contains("DirtyFrag"))
                assertTrue(cve.routePolicy.prefersShellTransport)
                assertEquals(900, cve.routePolicy.attemptTimeoutSec)
                assertNull(backendRunRefusal(cve, snapshot, flavor, null, false))
                assertEquals(cve, DfCatalog.requireCurrent(catalog(), snapshot, cve))

                assertEquals(dirty.kernelSu, cve.kernelSu)
                assertEquals(dirty, targets.single {
                    DfCatalog.isDirtyFragPayload(it) && it.flavor == flavor && it.matches(snapshot) &&
                        it.kernelSu.sha256 == dirty.kernelSu.sha256
                })
                assertEquals(DfCatalog.route, dirty.routePolicy)
                assertEquals(DfCatalog.DF_NATIVE_URL, dirty.exploit.url)
                assertFalse(dirty.routePolicy.prefersShellTransport)
                assertNull(backendRunRefusal(dirty, snapshot, flavor, null, false))
                assertEquals(dirty, DfCatalog.requireCurrent(catalog(), snapshot, dirty))
            }
        }
    }

    @Test fun unprofiledAndNearMatchKernelsKeepTheExistingDirtyFragRoute() {
        val snapshots = listOf(
            device,
            device.copy(kernelRelease = releases.getValue("S948BXXU7ZZLC") + "-other"),
            device.copy(kernelRelease = releases.getValue("S948BXXU7ZZLC").replace("p79489ee", "p0000000")),
        )
        snapshots.forEach { snapshot ->
            val profile = requireNotNull(DfCatalog.forDevice(catalog(), snapshot).resolveFor(snapshot))
            assertTrue(DfCatalog.isDirtyFragPayload(profile))
            assertFalse(DfCatalog.isCve99491Payload(profile))
            assertEquals(DfCatalog.route, profile.routePolicy)
            assertEquals(DfCatalog.DF_NATIVE_URL, profile.exploit.url)
            assertFalse(profile.routePolicy.prefersShellTransport)
        }
    }

    @Test fun substitutedCveArtifactsRoutesAndFirmwareAreRefused() {
        val snapshot = device.copy(
            incremental = "S948BXXU7ZZLC",
            kernelRelease = releases.getValue("S948BXXU7ZZLC"),
        )
        val profile = requireNotNull(DfCatalog.forDevice(catalog(), snapshot).resolveFor(snapshot))
        val replacements = listOf(
            profile.copy(exploit = profile.exploit.copy(sha256 = "a".repeat(64))),
            profile.copy(exploit = profile.exploit.copy(size = profile.exploit.size - 1)),
            profile.copy(routePolicy = DfCatalog.route),
            profile.copy(exploit = RemoteArtifact(DfCatalog.DF_NATIVE_URL, 0, verifySize = false)),
        )
        replacements.forEach { replacement ->
            assertNull(Cve99491Catalog.profileFor(replacement))
            assertTrue(runCatching {
                DfCatalog.requireCurrent(catalog(), snapshot, replacement)
            }.isFailure)
        }
        // An exact uname stays authoritative even when the incremental is
        // rewritten, but the regenerated current profile still refuses a
        // firmware identity that does not match the running device.
        val tamperedFirmware = profile.copy(firmware = profile.firmware?.copy(incremental = "other"))
        assertTrue(runCatching {
            DfCatalog.requireCurrent(catalog(), snapshot, tamperedFirmware)
        }.isFailure)
        assertTrue(runCatching {
            DfCatalog.requireCurrent(catalog(), device, profile)
        }.isFailure)
    }

    @Test fun cachedCveNeedsShellAndCannotEnterBeforeUnlockEarlyRoot() {
        val snapshot = device.copy(
            incremental = "S948USQU7ZZLC",
            model = "SM-S948U",
            kernelRelease = releases.getValue("S948USQU7ZZLC"),
        )
        val profile = requireNotNull(DfCatalog.forDevice(catalog(), snapshot).resolveFor(snapshot))
        val cached = CachedPayload(
            id = "fixture", profileId = profile.profileId, displayName = profile.displayName,
            models = profile.models.toList(), kernelVersions = profile.kernelVersions.toList(),
            requiresFreshP0Session = false, routePolicy = profile.routePolicy,
            exploit = profile.exploit, kernelSu = profile.kernelSu, flavor = profile.flavor,
            kernelSuVersion = profile.kernelSuVersion, sourceId = profile.sourceId,
            sourceLabel = profile.sourceLabel, firmware = profile.firmware,
            helperSha256 = Cve99491Catalog.EXPLOIT_SHA256,
            helperSize = Cve99491Catalog.EXPLOIT_SIZE,
        )
        assertTrue(bootPayloadNeedsShell(preferAttempted = false, attempted = null, cached = cached))
        assertTrue(bootPayloadNeedsShell(preferAttempted = true, attempted = cached, cached = null))
        assertNull(cacheRejectionReason(cached, Cve99491Catalog.EXPLOIT_SHA256,
            Cve99491Catalog.EXPLOIT_SIZE, snapshot, profile.profileId))
        assertNotNull(cacheRejectionReason(cached, "a".repeat(64), 1, snapshot, profile.profileId))

        val config = EarlyRootConfig(
            enabled = true, rootOnBoot = true, flavor = profile.flavor.id,
            model = snapshot.model, device = snapshot.device, incremental = snapshot.incremental,
            kernel = snapshot.kernelRelease, daemonHash = requireNotNull(profile.kernelSu.sha256),
            settleSeconds = 0, disableModules = false, wipeModules = false, protectImages = false,
        )
        assertFalse(config.matches(snapshot, profile))
        assertNull(config.afterVerifiedRun(snapshot, profile))

        val dirtySnapshot = device
        val dirty = requireNotNull(DfCatalog.forDevice(catalog(), dirtySnapshot).resolveFor(dirtySnapshot))
        val dirtyConfig = config.copy(
            flavor = dirty.flavor.id, model = dirtySnapshot.model, incremental = dirtySnapshot.incremental,
            kernel = dirtySnapshot.kernelRelease, daemonHash = requireNotNull(dirty.kernelSu.sha256),
        )
        assertTrue(dirtyConfig.matches(dirtySnapshot, dirty))
        assertNotNull(dirtyConfig.afterVerifiedRun(dirtySnapshot, dirty))
    }

    @Test fun beforeUnlockSwitchFollowsDirtyFragAndIgnoresCatalogSortOrder() {
        releases.forEach { (build, release) ->
            val snapshot = device.copy(
                model = when {
                    build.startsWith("S942") -> "SM-S942B"
                    build.startsWith("S947") -> "SM-S947B"
                    build.startsWith("S948B") -> "SM-S948B"
                    build.startsWith("S948U") -> "SM-S948U"
                    else -> "SM-S9480"
                },
                device = when {
                    build.startsWith("S942") -> "m1s"
                    build.startsWith("S947") -> "m2s"
                    else -> "m3q"
                },
                incremental = build,
                kernelRelease = release,
            )
            val targets = DfCatalog.forDevice(catalog(), snapshot)
            val sorted = targets.sortedBy { it.displayName }
            KernelSuFlavor.entries.forEach { flavor ->
                assertFalse(showsBeforeUnlockSwitch(snapshot, targets, flavor))
                assertFalse(showsBeforeUnlockSwitch(snapshot, sorted, flavor))
                assertTrue(cveIsTheDefaultMethod(release))
            }
        }
        assertTrue(showsBeforeUnlockSwitch(device, emptyList(), KernelSuFlavor.KernelSu))
        val ghost = device.copy(
            incremental = AzhlPort.identity.incremental,
            kernelRelease = AzhlPort.identity.kernelRelease,
            sdk = AzhlPort.identity.sdk,
        )
        assertFalse(showsBeforeUnlockSwitch(ghost, emptyList(), KernelSuFlavor.KernelSu))
        assertFalse(showsBeforeUnlockSwitch(
            device.copy(manufacturer = "Google", model = "Pixel 9"),
            emptyList(),
            KernelSuFlavor.KernelSu,
        ))
    }

    @Test fun launcherEnvironmentPinsTheStagedProfileAndSelectedBackend() {
        val environment = Cve99491Launch.environment(Cve99491Launch.REMOTE_PROFILE, "kernelsu-next")
        assertTrue(environment.contains("CVE99491_PROFILE=${Cve99491Launch.REMOTE_PROFILE}"))
        assertTrue(environment.contains("RMGU_FLAVOR=kernelsu-next"))
        assertTrue(environment.contains("TMPDIR=${Cve99491Launch.REMOTE_DIRECTORY}"))
        assertTrue(runCatching {
            Cve99491Launch.environment("/data/local/tmp/other", "kernelsu")
        }.isFailure)
        assertTrue(runCatching {
            Cve99491Launch.environment(Cve99491Launch.REMOTE_PROFILE, "unknown")
        }.isFailure)
    }

    @Test fun sameGkiPrebuiltLetsEveryS26UltraVariantUseThoseOffsets() {
        val stable = device.copy(
            model = "SM-S948N",
            incremental = "S948NKSS7BZL3",
            kernelRelease = "6.12.69-android16-6-p84ec37b-abogkiS948NKSS7BZL3-4k",
        )
        val beta = device.copy(
            model = "SM-S948W",
            incremental = "S948WVKU7ZZLC",
            kernelRelease = "6.12.69-android16-6-p79489ee-abogkiS948WVKU7ZZLC-4k",
        )
        val flavor = KernelSuFlavor.KernelSu
        val stableTargets = DfCatalog.forDevice(catalog(), stable)
        val stableCve = stableTargets.single {
            it.matches(stable) && it.flavor == flavor && DfCatalog.isCve99491Payload(it)
        }
        assertEquals(stableCve, stableTargets.resolveFor(stable, flavor))
        assertEquals("S948BXXS7BZL3", Cve99491Catalog.profileFor(stableCve)?.build)
        assertEquals(stable.kernelRelease, stableCve.firmware?.kernelRelease)
        assertTrue(stableCve.displayName.contains("S948NKSS7BZL3"))
        assertFalse(stableCve.displayName.contains("S948BXXS7BZL3"))
        assertFalse(stableCve.displayName.contains("dirtyfrag", ignoreCase = true))
        assertFalse(showsBeforeUnlockSwitch(stable, stableTargets, flavor))

        listOf("SM-S948B/DS", "SM-S948U1", "SM-S9480", "SC-53G", "SCG37").forEach { model ->
            val snapshot = stable.copy(model = model)
            val targets = DfCatalog.forDevice(catalog(), snapshot)
            assertNotNull(targets.singleOrNull {
                it.matches(snapshot) && it.flavor == flavor && DfCatalog.isCve99491Payload(it)
            })
            assertTrue(DfCatalog.isCve99491Payload(requireNotNull(targets.resolveFor(snapshot, flavor))))
        }

        val betaTargets = DfCatalog.forDevice(catalog(), beta)
        val betaCve = betaTargets.single {
            it.matches(beta) && it.flavor == flavor && DfCatalog.isCve99491Payload(it)
        }
        assertEquals(betaCve, betaTargets.resolveFor(beta, flavor))
        assertEquals("S948BXXU7ZZLC", Cve99491Catalog.profileFor(betaCve)?.build)
        assertTrue(betaCve.displayName.contains("S948WVKU7ZZLC"))
        assertFalse(betaCve.displayName.contains("S948BXXU7ZZLC"))
        assertFalse(showsBeforeUnlockSwitch(beta, betaTargets, flavor))
    }

    @Test fun smS948U1SharingTheUsKernelUsesTheBzl5Profile() {
        // Issue #97: SM-S948U1 reports firmware S948U1UES7BZL5, but its
        // kernel is the canonical abogkiS948USQS7BZL5 image. The exact uname
        // must select that profile instead of requiring incremental == build.
        val snapshot = device.copy(
            model = "SM-S948U1",
            incremental = "S948U1UES7BZL5",
            kernelRelease = releases.getValue("S948USQS7BZL5"),
        )
        val flavor = KernelSuFlavor.KernelSu
        val targets = DfCatalog.forDevice(catalog(), snapshot)
        val cve = targets.single {
            it.matches(snapshot) && it.flavor == flavor && DfCatalog.isCve99491Payload(it)
        }
        assertEquals(
            "cve-s26-392ce9466948e2b538217329140a946bf2ae1fe961e03cba4e16ea12570b1643-${flavor.id}",
            cve.profileId,
        )
        assertEquals(cve, targets.resolveFor(snapshot, flavor))
        assertEquals("S948USQS7BZL5", Cve99491Catalog.profileFor(cve)?.build)
        assertEquals(snapshot.kernelRelease, cve.firmware?.kernelRelease)
        assertTrue(cve.displayName.contains("S948U1UES7BZL5"))
        assertFalse(cve.displayName.contains("S948USQS7BZL5"))
        assertNull(backendRunRefusal(cve, snapshot, flavor, null, false))
        assertEquals(cve, DfCatalog.requireCurrent(catalog(), snapshot, cve))
        assertFalse(showsBeforeUnlockSwitch(snapshot, targets, flavor))
        assertTrue(cveIsTheDefaultMethod(snapshot.kernelRelease))
    }

    @Test fun aDifferentGkiPrebuiltStaysOnDirtyFrag() {
        listOf(
            "6.12.69-android16-6-p342046c-abogkiS948NKSS6BZK1-4k",
            "6.12.69-android16-6-p84ec37b-abogkiS948NKSS7BZL3-16k",
            "6.12.70-android16-6-p84ec37b-abogkiS948NKSS7BZL3-4k",
            releases.getValue("S948BXXS7BZL3") + "-vendor",
        ).forEach { release ->
            val snapshot = device.copy(
                model = "SM-S948N", incremental = "S948NKSS6BZK1", kernelRelease = release,
            )
            val targets = DfCatalog.forDevice(catalog(), snapshot)
            assertTrue(targets.none { DfCatalog.isCve99491Payload(it) && it.matches(snapshot) })
            assertTrue(DfCatalog.isDirtyFragPayload(requireNotNull(targets.resolveFor(snapshot))))
        }
    }

    private val foldDevice = device.copy(
        model = "SM-F971B", device = "h8q", incremental = "F971BXXS5AZL5",
        kernelRelease = "6.12.58-android16-6-p3cde1d4-abogkiF971BXXS5AZL5-4k",
    )

    @Test fun bundledFoldProfilesKeepTheirRecordedDeviceStatus() {
        // The S9480 TAIWAN BZL3 build was validated on a phone (issue #98, CI 199);
        // the Fold8 profile was then validated on SM-F971B with three successful
        // runs, so both record tested=1.
        val root = File("src/main/assets/cve99491/profiles")
        val s9480 = root.resolve("S9480ZHS6BZL3.profile").readLines()
            .single { it.startsWith("tested=") }
        assertEquals("tested=1", s9480)
        val fold = root.resolve("F971BXXS5AZL5.profile").readLines()
        assertEquals("tested=1", fold.single { it.startsWith("tested=") })
        assertEquals("release=6.12.58-android16-6-p3cde1d4-abogkiF971BXXS5AZL5-4k",
            fold.single { it.startsWith("release=") })
        // The sibling Fold8 builds have no RMGU device evidence yet, so they stay
        // tested=0 even though upstream ships F976BXXS5AZL5 as tested=1.
        listOf("F971USQS5AZL7", "F976BXXS5AZL5").forEach { build ->
            val lines = root.resolve("$build.profile").readLines()
            assertEquals(build, "tested=0", lines.single { it.startsWith("tested=") })
            assertEquals(build, "release=6.12.58-android16-6-p3cde1d4-abogki$build-4k",
                lines.single { it.startsWith("release=") })
            // Only the release line and the tested flag separate the three
            // files: every offset is identical to the validated profile.
            assertEquals(build, fold.filterNot { it.startsWith("release=") || it.startsWith("tested=") },
                lines.filterNot { it.startsWith("release=") || it.startsWith("tested=") })
        }
    }

    @Test fun fold8RefusesADirtyFragPayloadEvenFromAnExternalSource() {
        val cve = DfCatalog.forDevice(catalog(), foldDevice).single {
            it.matches(foldDevice) && it.flavor == KernelSuFlavor.KernelSu &&
                DfCatalog.isCve99491Payload(it)
        }
        // A feed that lists the same identity as a DirtyFrag payload must not put
        // an untested kernel patch on this port; only the CVE route is accepted.
        val dirty = cve.copy(
            profileId = "external-fold-dirty",
            exploit = RemoteArtifact(DfCatalog.DF_NATIVE_URL, 0, verifySize = false),
            routePolicy = DfCatalog.route,
        )
        assertFalse(dirty.matches(foldDevice))
        assertTrue(cve.matches(foldDevice))
        // The same identity on an S26 kernel keeps its DirtyFrag alternative.
        val s26 = device.copy(incremental = "S948BXXS7BZL3",
            kernelRelease = releases.getValue("S948BXXS7BZL3"))
        val s26Cve = DfCatalog.forDevice(catalog(), s26).single {
            it.matches(s26) && it.flavor == KernelSuFlavor.KernelSu && DfCatalog.isCve99491Payload(it)
        }
        assertTrue(s26Cve.copy(profileId = "external-s26-dirty",
            exploit = RemoteArtifact(DfCatalog.DF_NATIVE_URL, 0, verifySize = false),
            routePolicy = DfCatalog.route).matches(s26))
    }

    @Test fun fold8UsesOnlyTheCveRouteForItsOwnProfile() {
        val flavor = KernelSuFlavor.KernelSu
        val targets = DfCatalog.forDevice(catalog(), foldDevice)
        val cve = targets.single {
            it.matches(foldDevice) && it.flavor == flavor && DfCatalog.isCve99491Payload(it)
        }
        assertEquals(cve, targets.resolveFor(foldDevice, flavor))
        assertEquals("F971BXXS5AZL5", Cve99491Catalog.profileFor(cve)?.build)
        assertEquals(foldDevice.kernelRelease, cve.firmware?.kernelRelease)
        assertTrue(cve.profileId.startsWith("cve-fold-"))
        assertTrue(cve.displayName.contains("F971BXXS5AZL5"))
        assertFalse(cve.displayName.contains("dirtyfrag", ignoreCase = true))
        assertEquals(Cve99491Catalog.route, cve.routePolicy)
        assertEquals(Cve99491Catalog.exploitArtifact, cve.exploit)
        assertNull(backendRunRefusal(cve, foldDevice, flavor, null, false))
        assertEquals(cve, DfCatalog.requireCurrent(catalog(), foldDevice, cve))
        // Fold8 is CVE-only: the DirtyFrag chain was never tried on 6.12.58.
        assertTrue(targets.none { DfCatalog.isDirtyFragPayload(it) && it.matches(foldDevice) })
        assertFalse(showsBeforeUnlockSwitch(foldDevice, targets, flavor))
        assertTrue(cveIsTheDefaultMethod(foldDevice.kernelRelease))
        // SusFS is enabled for testing on this exact Fold8 kernel.
        assertEquals(SusfsTarget.Supported, susfsTargetFor(foldDevice))
    }

    @Test fun fold8VariantsUseTheirOwnBundledProfiles() {
        val flavor = KernelSuFlavor.KernelSu
        // Model, reported firmware incremental, running uname, resolved profile.
        val cases = listOf(
            listOf("SM-F971U", "F971USQS5AZL7",
                "6.12.58-android16-6-p3cde1d4-abogkiF971USQS5AZL7-4k", "F971USQS5AZL7"),
            // SM-F971U1 reports its own incremental on the US kernel image and has
            // no offsets file of its own, exactly like SM-S948U1 on the S26 side.
            listOf("SM-F971U1", "F971U1UES5AZL7",
                "6.12.58-android16-6-p3cde1d4-abogkiF971USQS5AZL7-4k", "F971USQS5AZL7"),
            listOf("SM-F976B", "F976BXXS5AZL5",
                "6.12.58-android16-6-p3cde1d4-abogkiF976BXXS5AZL5-4k", "F976BXXS5AZL5"),
        )
        cases.forEach { case ->
            val (model, incremental, release, build) = case
            // The dual-SIM name Samsung reports is the same model.
            listOf(model, "$model/DS").forEach { name ->
                val snapshot = foldDevice.copy(model = name, incremental = incremental,
                    kernelRelease = release)
                assertTrue("Fold route missing: $name", FoldPort.matches(snapshot))
                assertNull(RootPort.identityRefusal(snapshot))
                val targets = DfCatalog.forDevice(catalog(), snapshot)
                val cve = targets.single {
                    it.matches(snapshot) && it.flavor == flavor && DfCatalog.isCve99491Payload(it)
                }
                assertEquals(cve, targets.resolveFor(snapshot, flavor))
                assertEquals(build, Cve99491Catalog.profileFor(cve)?.build)
                assertEquals(snapshot.kernelRelease, cve.firmware?.kernelRelease)
                assertTrue(cve.displayName.contains(incremental))
                if (incremental != build) assertFalse(cve.displayName.contains(build))
                assertFalse(cve.displayName.contains("dirtyfrag", ignoreCase = true))
                assertTrue(cve.profileId.startsWith("cve-fold-"))
                assertEquals(Cve99491Catalog.route, cve.routePolicy)
                assertNull(backendRunRefusal(cve, snapshot, flavor, null, false))
                assertEquals(cve, DfCatalog.requireCurrent(catalog(), snapshot, cve))
                // Fold8 stays CVE-only: the DirtyFrag chain was never tried on 6.12.58.
                assertTrue(targets.none { DfCatalog.isDirtyFragPayload(it) && it.matches(snapshot) })
                assertFalse(showsBeforeUnlockSwitch(snapshot, targets, flavor))
                // SusFS is enabled for every bundled Fold8 model on its kernel.
                assertEquals(SusfsTarget.Supported, susfsTargetFor(snapshot))
            }
        }
    }

    @Test fun unsupportedFoldModelsAndIdentitiesStayRefused() {
        // SM-F971W has no bundled profile, and a Fold model reporting another
        // platform codename is refused instead of being given these offsets.
        listOf(
            foldDevice.copy(model = "SM-F971W"),
            foldDevice.copy(model = "SM-F971U", device = "m3q"),
            foldDevice.copy(model = "SM-F971U1", device = "m3q"),
            foldDevice.copy(model = "SM-F976B", device = "q7q"),
        ).forEach { snapshot ->
            assertFalse("Unexpected Fold route: $snapshot", FoldPort.matches(snapshot))
            assertFalse(RootPort.matches(snapshot))
            assertNotNull(RootPort.identityRefusal(snapshot))
            assertNull(DfCatalog.forDevice(catalog(), snapshot).resolveFor(snapshot))
        }
    }

    @Test fun fold8OnAnotherPrebuiltOrKernelLineIsRefused() {
        listOf(
            "6.12.58-android16-6-p84ec37b-abogkiF971BXXS5AZL5-4k",
            "6.12.69-android16-6-p3cde1d4-abogkiF971BXXS5AZL5-4k",
            "6.12.58-android16-6-p3cde1d4-abogkiF971BXXS6AZL6-16k",
        ).forEach { release ->
            val snapshot = foldDevice.copy(kernelRelease = release)
            assertFalse("Unexpected Fold route: $release", FoldPort.matches(snapshot))
            assertTrue(DfCatalog.forDevice(catalog(), snapshot).none {
                it.matches(snapshot) && DfCatalog.isCve99491Payload(it)
            })
        }
        // Identical offsets are only shared along the same kernel line.
        val canonical = File("src/main/assets/cve99491/profiles/F971BXXS5AZL5.profile").readText()
        assertTrue(runCatching {
            Cve99491Catalog.profileTextForDevice(
                canonical,
                "6.12.58-android16-6-p3cde1d4-abogkiF971BXXS5AZL5-4k",
                "6.12.69-android16-6-p3cde1d4-abogkiF971BXXS6AZL6-4k",
            )
        }.isFailure)
        // A later SM-F971B build on the same 6.12.58 p3cde1d4 kernel reuses the
        // offsets with only the release line rewritten.
        val siblingRelease = "6.12.58-android16-6-p3cde1d4-abogkiF971BXXU6AZL6-4k"
        val rewritten = Cve99491Catalog.profileTextForDevice(
            canonical, "6.12.58-android16-6-p3cde1d4-abogkiF971BXXS5AZL5-4k", siblingRelease,
        )
        assertEquals("release=$siblingRelease",
            rewritten.lineSequence().single { it.startsWith("release=") })
        val sibling = foldDevice.copy(incremental = "F971BXXU6AZL6", kernelRelease = siblingRelease)
        val flavor = KernelSuFlavor.KernelSu
        val siblingCve = DfCatalog.forDevice(catalog(), sibling).single {
            it.matches(sibling) && it.flavor == flavor && DfCatalog.isCve99491Payload(it)
        }
        assertEquals("F971BXXS5AZL5", Cve99491Catalog.profileFor(siblingCve)?.build)
        assertEquals(siblingCve, DfCatalog.requireCurrent(catalog(), sibling, siblingCve))
    }

    @Test fun regionalStagingRewritesOnlyTheReleaseLine() {
        fun fields(build: String) = File("src/main/assets/cve99491/profiles/$build.profile").readLines()
            .filter { "=" in it }
            .associate { it.substringBefore("=") to it.substringAfter("=") }
        val stableB = fields("S948BXXS7BZL3")
        val stableU = fields("S948USQS7BZL5")
        assertEquals(stableB.filterKeys { it != "release" }, stableU.filterKeys { it != "release" })
        val betaB = fields("S948BXXU7ZZLC")
        val betaU = fields("S948USQU7ZZLC")
        betaB.filterKeys { it != "release" }.forEach { (key, value) ->
            assertEquals(value, betaU.getValue(key))
        }
        assertNotEquals(stableB["site_slide_input"], betaB["site_slide_input"])
        assertNotEquals(stableB["addr_creds_hash"], betaB["addr_creds_hash"])

        listOf(
            "S948BXXS7BZL3" to "6.12.69-android16-6-p84ec37b-abogkiS948NKSS7BZL3-4k",
            "S948BXXU7ZZLC" to "6.12.69-android16-6-p79489ee-abogkiS948WVKU7ZZLC-4k",
        ).forEach { (build, live) ->
            val canonical = releases.getValue(build)
            val text = File("src/main/assets/cve99491/profiles/$build.profile").readText()
            val rewritten = Cve99491Catalog.profileTextForDevice(text, canonical, live)
            assertEquals("release=$live", rewritten.lineSequence().single { it.startsWith("release=") })
            assertFalse(rewritten.contains(canonical))
            assertEquals(
                text.lineSequence().filterNot { it.startsWith("release=") }.joinToString("\n"),
                rewritten.lineSequence().filterNot { it.startsWith("release=") }.joinToString("\n"),
            )
        }
        val canonical = File("src/main/assets/cve99491/profiles/S948BXXS7BZL3.profile").readText()
        assertTrue(runCatching {
            Cve99491Catalog.profileTextForDevice(
                canonical,
                releases.getValue("S948BXXS7BZL3"),
                "6.12.69-android16-6-p342046c-abogkiS948NKSS6BZK1-4k",
            )
        }.isFailure)
        assertTrue(runCatching {
            Cve99491Catalog.profileTextForDevice(
                canonical,
                releases.getValue("S948BXXS7BZL3"),
                releases.getValue("S948BXXS7BZL3") + "\n",
            )
        }.isFailure)
    }
}
