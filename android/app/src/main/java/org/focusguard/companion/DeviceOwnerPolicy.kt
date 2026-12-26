package org.focusguard.companion

import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.os.Build
import android.os.UserManager

object DeviceOwnerPolicy {
    fun isOwner(context: Context): Boolean =
        context.getSystemService(DevicePolicyManager::class.java).isDeviceOwnerApp(context.packageName)

    /**
     * Applies restrictions only after Android has explicitly enrolled this package
     * as Device Owner. VPN lockdown is intentionally false: this release is DNS-only,
     * not a full-tunnel VPN, and lockdown could cut off normal internet traffic.
     */
    fun apply(context: Context): String {
        val manager = context.getSystemService(DevicePolicyManager::class.java)
        check(BuildConfig.BUILD_TYPE == "release") {
            "Device Owner enrollment is disabled in debug builds. Install the consistently signed release APK first."
        }
        check(manager.isDeviceOwnerApp(context.packageName)) {
            "FocusGuard is not enrolled as Device Owner. Follow the enrollment instructions first."
        }
        val admin = ComponentName(context, FocusGuardDeviceAdminReceiver::class.java)
        manager.setUninstallBlocked(admin, context.packageName, true)
        manager.addUserRestriction(admin, UserManager.DISALLOW_APPS_CONTROL)
        manager.addUserRestriction(admin, UserManager.DISALLOW_UNINSTALL_APPS)
        manager.addUserRestriction(admin, UserManager.DISALLOW_CONFIG_VPN)
        manager.addUserRestriction(admin, UserManager.DISALLOW_FACTORY_RESET)
        manager.addUserRestriction(admin, UserManager.DISALLOW_SAFE_BOOT)
        manager.addUserRestriction(admin, UserManager.DISALLOW_DEBUGGING_FEATURES)
        manager.addUserRestriction(admin, UserManager.DISALLOW_ADD_USER)
        manager.addUserRestriction(admin, UserManager.DISALLOW_USER_SWITCH)
        if (Build.VERSION.SDK_INT >= 29) {
            manager.addUserRestriction(admin, UserManager.DISALLOW_CONFIG_PRIVATE_DNS)
        }
        manager.setAlwaysOnVpnPackage(admin, context.packageName, false)
        return "Device Owner active • uninstall restricted • VPN always-on • VPN lockdown OFF"
    }
}
