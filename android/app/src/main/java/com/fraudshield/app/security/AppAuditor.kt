package com.fraudshield.app.security

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Scans installed apps and scores each one's permission set via
 * PermissionRiskScorer. Requires QUERY_ALL_PACKAGES on Android 11+ — this is
 * one of Google's most heavily restricted permissions; Play Store review
 * requires explicit justification for why the app's CORE functionality
 * needs to see all installed apps (an app-security auditor is one of the
 * accepted legitimate categories, alongside antivirus/launcher/backup apps —
 * but expect real review scrutiny, not a rubber stamp).
 */
object AppAuditor {

    data class AppRiskEntry(
        val packageName: String,
        val appLabel: String,
        val riskAssessment: PermissionRiskScorer.RiskAssessment,
        val isSystemApp: Boolean,
        val isSideloaded: Boolean
    )

    suspend fun scanInstalledApps(context: Context): List<AppRiskEntry> = withContext(Dispatchers.Default) {
        val pm = context.packageManager
        val packages = getInstalledPackagesCompat(pm)

        val results = mutableListOf<AppRiskEntry>()

        for (packageInfo in packages) {
            val appInfo = packageInfo.applicationInfo ?: continue
            val permissions = packageInfo.requestedPermissions?.toList() ?: emptyList()
            val isSystemApp = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            val isSideloaded = isSideloaded(pm, packageInfo.packageName)

            val assessment = PermissionRiskScorer.assess(permissions, isSystemApp, isSideloaded)

            val label = try {
                pm.getApplicationLabel(appInfo).toString()
            } catch (e: Exception) {
                packageInfo.packageName
            }

            results.add(
                AppRiskEntry(
                    packageName = packageInfo.packageName,
                    appLabel = label,
                    riskAssessment = assessment,
                    isSystemApp = isSystemApp,
                    isSideloaded = isSideloaded
                )
            )
        }

        results.sortedByDescending { it.riskAssessment.score }
    }

    private fun getInstalledPackagesCompat(pm: PackageManager): List<PackageInfo> {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong()))
        } else {
            @Suppress("DEPRECATION")
            pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)
        }
    }

    private fun isSideloaded(pm: PackageManager, packageName: String): Boolean {
        val installer = try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                pm.getInstallSourceInfo(packageName).installingPackageName
            } else {
                @Suppress("DEPRECATION")
                pm.getInstallerPackageName(packageName)
            }
        } catch (e: Exception) {
            null
        }
        // No installer recorded (null) OR an installer that isn't the Play
        // Store both indicate the app didn't come through the Play Store's
        // normal install path — sideloaded, ADB-installed, or from another
        // app store entirely.
        return installer == null || installer != "com.android.vending"
    }
}
