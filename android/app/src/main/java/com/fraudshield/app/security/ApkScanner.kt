package com.fraudshield.app.security

import android.content.Context
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileOutputStream

/**
 * Extracts package name, app label, and requested permissions from an APK
 * file BEFORE installing it, via PackageManager.getPackageArchiveInfo() —
 * this parses the APK's manifest locally, no install/execution involved.
 *
 * This is metadata analysis only: what the app DECLARES it wants, not a scan
 * of its actual code/bytecode for malicious behavior. A well-behaved-looking
 * manifest doesn't guarantee a safe app, and a scary-looking permission list
 * doesn't guarantee a malicious one — same caveat as the installed-app
 * auditor, presented as "worth reviewing," not a verdict.
 */
object ApkScanner {

    data class ApkInfo(
        val packageName: String,
        val appLabel: String,
        val versionName: String?,
        val permissions: List<String>,
        val riskAssessment: PermissionRiskScorer.RiskAssessment,
        val localFilePath: String
    )

    suspend fun analyze(context: Context, apkUri: Uri): ApkInfo? = withContext(Dispatchers.IO) {
        val localPath = resolveToLocalFile(context, apkUri) ?: return@withContext null

        try {
            val pm = context.packageManager
            val packageInfo = getPackageArchiveInfoCompat(pm, localPath) ?: return@withContext null

            // getPackageArchiveInfo returns an ApplicationInfo whose sourceDir
            // isn't set to the actual file — without this, getApplicationLabel
            // and getApplicationIcon fail or return generic placeholders.
            packageInfo.applicationInfo?.sourceDir = localPath
            packageInfo.applicationInfo?.publicSourceDir = localPath

            val permissions = packageInfo.requestedPermissions?.toList() ?: emptyList()
            // A not-yet-installed sideloaded APK is definitionally sideloaded —
            // isSystemApp is always false here (system apps don't arrive as a
            // standalone APK file a user picks to scan).
            val assessment = PermissionRiskScorer.assess(permissions, isSystemApp = false, isSideloaded = true)

            val label = try {
                packageInfo.applicationInfo?.let { pm.getApplicationLabel(it).toString() }
                    ?: packageInfo.packageName
            } catch (e: Exception) {
                packageInfo.packageName
            }

            ApkInfo(
                packageName = packageInfo.packageName,
                appLabel = label,
                versionName = packageInfo.versionName,
                permissions = permissions,
                riskAssessment = assessment,
                localFilePath = localPath
            )
        } catch (e: Exception) {
            android.util.Log.w("ApkScanner", "Failed to analyze APK: ${e.message}")
            null
        }
    }

    private fun getPackageArchiveInfoCompat(pm: PackageManager, path: String) =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getPackageArchiveInfo(path, PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong()))
        } else {
            @Suppress("DEPRECATION")
            pm.getPackageArchiveInfo(path, PackageManager.GET_PERMISSIONS)
        }

    /**
     * getPackageArchiveInfo needs a real filesystem path — content:// URIs
     * (the normal result from a Storage Access Framework file picker) don't
     * work directly, so copy to a private cache file first when needed.
     */
    private fun resolveToLocalFile(context: Context, uri: Uri): String? {
        if (uri.scheme == "file") return uri.path

        return try {
            val cacheFile = File(context.cacheDir, "scan_temp_${System.currentTimeMillis()}.apk")
            context.contentResolver.openInputStream(uri)?.use { input ->
                FileOutputStream(cacheFile).use { output ->
                    input.copyTo(output)
                }
            } ?: return null
            cacheFile.absolutePath
        } catch (e: Exception) {
            android.util.Log.w("ApkScanner", "Failed to copy APK to local cache: ${e.message}")
            null
        }
    }
}
