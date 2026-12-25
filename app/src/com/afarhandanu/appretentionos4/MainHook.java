package com.afarhandanu.appretentionos4;

import android.content.Context;
import android.util.ArrayMap;

import java.lang.reflect.Method;
import java.util.Collections;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XSharedPreferences;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage.LoadPackageParam;

/**
 * AppRetentionOS4 v1.1 — Per-app whitelist anti-kill & AOSP cached-app freezer
 * disabler for HyperOS 4 (OS4.0) / Android 17 (SDK 37).
 *
 * Hooks system_server ("android") and PowerKeeper ("com.miui.powerkeeper"),
 * but ONLY blocks freeze/kill/compaction for packages selected in the
 * AppRetentionOS4 UI (via LSPosed XSharedPreferences). All unselected apps
 * are bypassed completely.
 */
public class MainHook implements IXposedHookLoadPackage {

    private static final String TAG = "[AppRetentionOS4] ";
    private static final String MODULE_PKG = "com.afarhandanu.appretentionos4";
    private static final String PREFS_NAME = "whitelist";
    private static final String KEY_PACKAGES = "packages";
    private static final long RELOAD_TTL_MS = 2000L;

    private static XSharedPreferences xPrefs;
    private static volatile long lastReloadMs = 0L;
    private static volatile Set<String> cachedWhitelist = Collections.emptySet();

    // Runtime map of UIDs belonging to whitelisted packages (populated as hooks see them)
    private static final Set<Integer> protectedUids = ConcurrentHashMap.newKeySet();

    private static int okCount = 0;
    private static int skipCount = 0;

    @Override
    public void handleLoadPackage(LoadPackageParam lpparam) {
        if ("android".equals(lpparam.packageName)) {
            okCount = 0;
            skipCount = 0;
            initPrefs();
            log("Initializing per-app system_server hooks (SDK " + android.os.Build.VERSION.SDK_INT + ")");
            hookAosp(lpparam.classLoader);
            hookHyperOS(lpparam.classLoader);
            log("system_server done: hooked=" + okCount + ", skipped=" + skipCount
                    + ", initial whitelist=" + cachedWhitelist.size());
        } else if ("com.miui.powerkeeper".equals(lpparam.packageName)) {
            okCount = 0;
            skipCount = 0;
            initPrefs();
            log("Initializing per-app PowerKeeper hooks");
            hookPowerKeeper(lpparam.classLoader);
            log("PowerKeeper done: hooked=" + okCount + ", skipped=" + skipCount
                    + ", initial whitelist=" + cachedWhitelist.size());
        }
    }

    private void initPrefs() {
        try {
            xPrefs = new XSharedPreferences(MODULE_PKG, PREFS_NAME);
            xPrefs.makeWorldReadable();
            reloadWhitelistIfNeeded(true);
        } catch (Throwable t) {
            log("WARN: XSharedPreferences init failed: " + t.getMessage());
        }
    }

    private Set<String> getWhitelist() {
        reloadWhitelistIfNeeded(false);
        return cachedWhitelist;
    }

    private void reloadWhitelistIfNeeded(boolean force) {
        if (xPrefs == null) return;
        long now = System.currentTimeMillis();
        if (!force && (now - lastReloadMs) < RELOAD_TTL_MS) return;
        lastReloadMs = now;
        try {
            xPrefs.reload();
            Set<String> raw = xPrefs.getStringSet(KEY_PACKAGES, null);
            if (raw == null || raw.isEmpty()) {
                if (!cachedWhitelist.isEmpty()) {
                    cachedWhitelist = Collections.emptySet();
                    protectedUids.clear();
                    log("Whitelist cleared (bypassing all apps)");
                }
            } else {
                Set<String> copy = new HashSet<>(raw);
                if (!copy.equals(cachedWhitelist)) {
                    cachedWhitelist = Collections.unmodifiableSet(copy);
                    protectedUids.clear();
                    log("Whitelist updated: " + cachedWhitelist);
                }
            }
        } catch (Throwable t) {
            log("WARN: XSharedPreferences reload failed: " + t.getMessage());
        }
    }

    private boolean isProtectedPkg(String pkg) {
        if (pkg == null || pkg.isEmpty()) return false;
        int colon = pkg.indexOf(':');
        if (colon > 0) pkg = pkg.substring(0, colon);
        return getWhitelist().contains(pkg);
    }

    private boolean isProtectedObj(Object obj) {
        if (obj == null) return false;
        if (getWhitelist().isEmpty()) return false;

        if (obj instanceof String) {
            return isProtectedPkg((String) obj);
        }

        // 1. Direct getPackageName() (ProcessRecordInternal, IRunningProcess, etc.)
        try {
            Object pkgObj = XposedHelpers.callMethod(obj, "getPackageName");
            if (pkgObj instanceof String && isProtectedPkg((String) pkgObj)) {
                recordUidIfPresent(obj);
                return true;
            }
        } catch (Throwable ignored) {}

        // 2. getProcessPackageNames() (ProcessRecordInternal multi-pkg)
        try {
            Object arr = XposedHelpers.callMethod(obj, "getProcessPackageNames");
            if (arr instanceof String[]) {
                for (String p : (String[]) arr) {
                    if (isProtectedPkg(p)) {
                        recordUidIfPresent(obj);
                        return true;
                    }
                }
            }
        } catch (Throwable ignored) {}

        // 3. info.packageName (ApplicationInfo)
        try {
            Object info = XposedHelpers.getObjectField(obj, "info");
            if (info != null) {
                Object p = XposedHelpers.getObjectField(info, "packageName");
                if (p instanceof String && isProtectedPkg((String) p)) {
                    recordUidIfPresent(obj);
                    return true;
                }
            }
        } catch (Throwable ignored) {}

        // 4. processName field fallback
        try {
            Object pn = XposedHelpers.getObjectField(obj, "processName");
            if (pn instanceof String && isProtectedPkg((String) pn)) {
                recordUidIfPresent(obj);
                return true;
            }
        } catch (Throwable ignored) {}

        // 5. UidRecord — iterate its ProcessRecords
        try {
            Object num = XposedHelpers.callMethod(obj, "getNumOfProcs");
            if (num instanceof Integer) {
                int count = (Integer) num;
                for (int i = 0; i < count; i++) {
                    Object pr = XposedHelpers.callMethod(obj, "getProcessRecordByIndex", i);
                    if (pr != null && isProtectedObj(pr)) {
                        return true;
                    }
                }
            }
        } catch (Throwable ignored) {}

        // 6. miui.process.ProcessConfig
        try {
            Object kp = XposedHelpers.callMethod(obj, "getKillingPackage");
            if (kp instanceof String && isProtectedPkg((String) kp)) {
                return true;
            }
        } catch (Throwable ignored) {}
        try {
            Object maps = XposedHelpers.callMethod(obj, "getKillingPackageMaps");
            if (maps instanceof Map) {
                for (Object val : ((Map<?, ?>) maps).values()) {
                    if (val instanceof List) {
                        for (Object item : (List<?>) val) {
                            if (item instanceof String && isProtectedPkg((String) item)) {
                                return true;
                            }
                        }
                    } else if (val instanceof String && isProtectedPkg((String) val)) {
                        return true;
                    }
                }
            }
        } catch (Throwable ignored) {}

        return false;
    }

    private void recordUidIfPresent(Object obj) {
        try {
            Object uid = XposedHelpers.getObjectField(obj, "uid");
            if (uid instanceof Integer && (Integer) uid >= 10000) {
                protectedUids.add((Integer) uid);
                return;
            }
        } catch (Throwable ignored) {}
        try {
            Object uid = XposedHelpers.callMethod(obj, "getUid");
            if (uid instanceof Integer && (Integer) uid >= 10000) {
                protectedUids.add((Integer) uid);
            }
        } catch (Throwable ignored) {}
    }

    private boolean isProtectedUid(int uid) {
        return uid >= 10000 && !getWhitelist().isEmpty() && protectedUids.contains(uid);
    }

    // -------------------------------------------------------------------------
    // Per-app AOSP hooks (services.jar)
    // Unselected apps bypass completely.
    // -------------------------------------------------------------------------
    private void hookAosp(ClassLoader cl) {
        // 1. CachedAppOptimizer — block freeze/compaction only for whitelisted apps
        final String cao = "com.android.server.am.CachedAppOptimizer";
        blockVoidForArg(cl, cao, "freezeAppAsyncLSP", 0, "com.android.server.am.ProcessRecord", long.class);
        blockVoidForArg(cl, cao, "freezeAppAsyncLSP", 0, "com.android.server.am.ProcessRecord");
        blockVoidForArg(cl, cao, "freezeAppAsyncImmediateLSP", 0, "com.android.server.am.ProcessRecord");
        blockVoidForArg(cl, cao, "freezeAppAsyncAtEarliestLSP", 0, "com.android.server.am.ProcessRecord");
        blockVoidForArg(cl, cao, "freezeAppAsyncInternalLSP", 0, "com.android.server.am.ProcessRecord", long.class, boolean.class);
        blockVoidForArg(cl, cao, "forceFreezeAppAsyncLSP", 0, "com.android.server.am.ProcessRecord");
        blockReturnForArg(cl, cao, "compactApp", 0, false,
                "com.android.server.am.ProcessRecord",
                "com.android.server.am.CachedAppOptimizer$CompactProfile",
                "com.android.server.am.CachedAppOptimizer$CompactSource",
                boolean.class);
        // killFrozenProcess(int pid, String reason, int uid, int ...)
        hookSafe(cl, cao, "killFrozenProcess", new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) {
                if (param.args.length >= 3 && param.args[2] instanceof Integer) {
                    int uid = (Integer) param.args[2];
                    if (isProtectedUid(uid)) {
                        log("BLOCK CachedAppOptimizer#killFrozenProcess uid=" + uid);
                        param.setResult(null);
                    }
                }
            }
        }, int.class, String.class, int.class, int.class);

        // 2. ActivityManagerService
        final String ams = "com.android.server.am.ActivityManagerService";
        blockReturnForArg(cl, ams, "checkExcessivePowerUsageLPr", 6, false,
                long.class, boolean.class, long.class, String.class, String.class, int.class,
                "com.android.server.am.ProcessRecord");
        blockVoidForArg(cl, ams, "killBackgroundProcesses", 0, String.class, int.class);
        blockVoidForArg(cl, ams, "killBackgroundProcesses", 0, String.class, int.class, String.class);

        // 3. ProcessList
        final String pl = "com.android.server.am.ProcessList";
        hookSafe(cl, pl, "freezePackageCgroup", new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) {
                if (param.args.length >= 2 && Boolean.TRUE.equals(param.args[1]) && param.args[0] instanceof Integer) {
                    int uid = (Integer) param.args[0];
                    if (isProtectedUid(uid)) {
                        log("BLOCK ProcessList#freezePackageCgroup uid=" + uid);
                        param.setResult(false);
                    }
                }
            }
        }, int.class, boolean.class);
        blockReturnForArg(cl, pl, "killAppIfBgRestrictedAndCachedIdleLocked", 0, 0L,
                "com.android.server.am.psc.ProcessRecordInternal", long.class);
        blockVoidForArg(cl, pl, "killAppIfBgRestrictedAndCachedIdleLocked", 0,
                "com.android.server.am.UidRecord");

        // 4. OomAdjuster (Android 17 package: com.android.server.am.psc.*)
        final String oa = "com.android.server.am.psc.OomAdjuster";
        blockReturnForArg(cl, oa, "getFreezePolicy", 0, false,
                "com.android.server.am.psc.ProcessRecordInternal");
        blockVoidForArg(cl, oa, "updateAppFreezeStateLSP", 0,
                "com.android.server.am.psc.ProcessRecordInternal",
                int.class, boolean.class, int.class, int.class);
    }

    // -------------------------------------------------------------------------
    // Per-app HyperOS 4 hooks (miui-services.jar)
    // Unselected apps bypass completely.
    // -------------------------------------------------------------------------
    private void hookHyperOS(ClassLoader cl) {
        // 5. MemoryFreezeStubImpl — report whitelisted apps natively as Xiaomi MFZ whitelist
        final String mfz = "com.android.server.am.MemoryFreezeStubImpl";
        hookSafe(cl, mfz, "isMemoryFreezeWhiteList", new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) {
                if (param.args.length >= 1 && isProtectedObj(param.args[0])) {
                    param.setResult(true);
                }
            }
        }, String.class);

        // 6. ProcessMemoryCleaner
        final String pmc = "com.android.server.am.ProcessMemoryCleaner";
        blockReturnForArg(cl, pmc, "killPackage", 0, 0L,
                "com.miui.server.smartpower.IAppState$IRunningProcess", int.class, String.class);
        blockReturnForArg(cl, pmc, "killPackage", 0, 0L,
                "com.miui.server.smartpower.IAppState$IRunningProcess", String.class);
        blockReturnForArg(cl, pmc, "killProcess", 0, 0L,
                "com.miui.server.smartpower.IAppState$IRunningProcess", int.class, String.class);
        blockReturnForArg(cl, pmc, "killProcess", 0, 0L,
                "com.miui.server.smartpower.IAppState$IRunningProcess", String.class);
        blockReturnForArg(cl, pmc, "checkAndKillCachedCTSProcess", 0, false,
                "com.miui.server.smartpower.IAppState$IRunningProcess");
        blockVoidForArg(cl, pmc, "compactBackgroundProcess", 0,
                "com.miui.server.smartpower.IAppState$IRunningProcess", boolean.class);
        blockVoidForArg(cl, pmc, "compactBackgroundProcess", 1, int.class, String.class);

        // 7. ProcessPowerCleaner
        final String ppc = "com.android.server.am.ProcessPowerCleaner";
        blockReturnForArg(cl, ppc, "handleKillApp", 0, false, "miui.process.ProcessConfig");
        blockReturnForArg(cl, ppc, "powerKillProcess", 0, false, "miui.process.ProcessConfig");
        blockVoidForArg(cl, ppc, "handleThermalKillProc", 0, "miui.process.ProcessConfig");
        hookProcessConfigFilter(cl, ppc, "handleKillAll", "miui.process.ProcessConfig", boolean.class);

        // 8. SystemPressureController
        final String spc = "com.android.server.am.SystemPressureController";
        blockReturnForArg(cl, spc, "kill", 0, false, "miui.process.ProcessConfig");
        blockReturnForArg(cl, spc, "powerKillProcess", 0, false, "miui.process.ProcessConfig");
        blockReturnForArg(cl, spc, "sceneKillProcess", 0, false, "miui.process.ProcessConfig");
        blockReturnForArg(cl, spc, "killPackage", 0, 0L,
                "com.android.server.am.ProcessRecord", int.class, String.class);
        blockReturnForArg(cl, spc, "killPackage", 0, 0L,
                "com.android.server.am.ProcessRecord", String.class);
        blockReturnForArg(cl, spc, "killProcess", 0, 0L,
                "com.android.server.am.ProcessRecord", int.class, String.class);
        blockReturnForArg(cl, spc, "killProcess", 0, 0L,
                "com.android.server.am.ProcessRecord", String.class);
        blockVoidForArg(cl, spc, "compactBackgroundProcess", 0,
                "com.miui.server.smartpower.IAppState$IRunningProcess", boolean.class);
        blockVoidForArg(cl, spc, "compactBackgroundProcess", 1, int.class, String.class);
        blockVoidForArg(cl, spc, "performCompaction", 0, String.class, int.class);

        // 9. MemoryStandardProcessControl — filter out whitelisted apps from kill Set
        final String mspc = "com.android.server.am.MemoryStandardProcessControl";
        hookSafe(cl, mspc, "doClean", new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) {
                if (getWhitelist().isEmpty() || param.args.length < 1 || !(param.args[0] instanceof Set)) return;
                Set<?> set = (Set<?>) param.args[0];
                try {
                    Iterator<?> it = set.iterator();
                    while (it.hasNext()) {
                        Object item = it.next();
                        if (isProtectedObj(item)) {
                            it.remove();
                            log("BLOCK MemoryStandardProcessControl#doClean removed protected entry");
                        }
                    }
                } catch (Throwable ignored) {}
            }
        }, Set.class, boolean.class);

        // 10. MiuiMemReclaimer — skip compaction only for protected processes
        final String mmr = "com.android.server.am.MiuiMemReclaimer";
        blockVoidForArg(cl, mmr, "performCompactProcess", 0,
                "com.miui.server.smartpower.IAppState$IRunningProcess", int.class);
        blockVoidForArg(cl, mmr, "runProcCompaction", 0,
                "com.miui.server.smartpower.IAppState$IRunningProcess", int.class);
        blockReturnForArg(cl, mmr, "isCompactNeeded", 0, false,
                "com.miui.server.smartpower.IAppState$IRunningProcess", int.class);

        // 11. PreloadAppControllerImpl
        blockReturnForArg(cl, "com.android.server.am.PreloadAppControllerImpl", "killPreloadApp", 0, 0, String.class);
    }

    // -------------------------------------------------------------------------
    // Per-app PowerKeeper hook (com.miui.powerkeeper)
    // -------------------------------------------------------------------------
    private void hookPowerKeeper(ClassLoader cl) {
        blockReturnForArg(cl, "miui.process.ProcessManager", "kill", 0, false, "miui.process.ProcessConfig");
    }

    // -------------------------------------------------------------------------
    // Safe if-exists hook helpers
    // -------------------------------------------------------------------------
    private void hookProcessConfigFilter(ClassLoader cl, String className, String methodName, Object... paramTypes) {
        hookSafe(cl, className, methodName, new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) {
                if (getWhitelist().isEmpty() || param.args.length < 1 || param.args[0] == null) return;
                Object cfg = param.args[0];
                // Strip protected packages out of mKillingPackageMaps so other apps still get killed normally
                try {
                    Object mapsObj = XposedHelpers.callMethod(cfg, "getKillingPackageMaps");
                    if (mapsObj instanceof ArrayMap) {
                        ArrayMap<?, ?> map = (ArrayMap<?, ?>) mapsObj;
                        for (int i = 0; i < map.size(); i++) {
                            Object val = map.valueAt(i);
                            if (val instanceof List) {
                                List<?> list = (List<?>) val;
                                Iterator<?> it = list.iterator();
                                while (it.hasNext()) {
                                    Object pkg = it.next();
                                    if (pkg instanceof String && isProtectedPkg((String) pkg)) {
                                        it.remove();
                                        log("BLOCK " + shortName(className) + "#" + methodName + " pkg=" + pkg);
                                    }
                                }
                            }
                        }
                    }
                } catch (Throwable ignored) {}
                // If single killing package matches, cancel the entire call
                try {
                    Object kp = XposedHelpers.callMethod(cfg, "getKillingPackage");
                    if (kp instanceof String && isProtectedPkg((String) kp)) {
                        log("BLOCK " + shortName(className) + "#" + methodName + " pkg=" + kp);
                        param.setResult(null);
                    }
                } catch (Throwable ignored) {}
            }
        }, paramTypes);
    }

    private void blockVoidForArg(ClassLoader cl, String className, String methodName, int argIndex, Object... paramTypes) {
        blockReturnForArg(cl, className, methodName, argIndex, null, paramTypes);
    }

    private void blockReturnForArg(ClassLoader cl, String className, String methodName, int argIndex, Object returnVal, Object... paramTypes) {
        hookSafe(cl, className, methodName, new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) {
                if (param.args.length <= argIndex) return;
                if (isProtectedObj(param.args[argIndex])) {
                    log("BLOCK " + shortName(className) + "#" + methodName);
                    param.setResult(returnVal);
                }
            }
        }, paramTypes);
    }

    private void hookSafe(ClassLoader cl, String className, String methodName, XC_MethodHook callback, Object... paramTypes) {
        try {
            Class<?> clazz = XposedHelpers.findClassIfExists(className, cl);
            if (clazz == null) {
                skipCount++;
                log("SKIP class missing: " + className + "#" + methodName);
                return;
            }
            Class<?>[] resolved = new Class<?>[paramTypes.length];
            for (int i = 0; i < paramTypes.length; i++) {
                Object pt = paramTypes[i];
                if (pt instanceof Class<?>) {
                    resolved[i] = (Class<?>) pt;
                } else if (pt instanceof String) {
                    Class<?> pClass = XposedHelpers.findClassIfExists((String) pt, cl);
                    if (pClass == null) {
                        skipCount++;
                        log("SKIP param missing (" + pt + "): " + className + "#" + methodName);
                        return;
                    }
                    resolved[i] = pClass;
                } else {
                    skipCount++;
                    log("SKIP invalid param spec: " + className + "#" + methodName);
                    return;
                }
            }
            Method method = clazz.getDeclaredMethod(methodName, resolved);
            method.setAccessible(true);
            XposedBridge.hookMethod(method, callback);
            okCount++;
            log("OK: " + shortName(className) + "#" + methodName + "(" + resolved.length + ")");
        } catch (NoSuchMethodException e) {
            skipCount++;
            log("SKIP method missing: " + className + "#" + methodName);
        } catch (Throwable t) {
            skipCount++;
            log("SKIP error on " + className + "#" + methodName + ": " + t.getClass().getSimpleName() + ": " + t.getMessage());
        }
    }

    private static String shortName(String fqcn) {
        int idx = fqcn.lastIndexOf('.');
        return idx >= 0 ? fqcn.substring(idx + 1) : fqcn;
    }

    private static void log(String msg) {
        XposedBridge.log(TAG + msg);
    }
}
