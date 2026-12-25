package com.afarhandanu.appretentionos4;

import android.app.job.JobParameters;
import android.content.Context;

import java.lang.reflect.Method;
import java.util.List;
import java.util.Set;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XC_MethodReplacement;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage.LoadPackageParam;

/**
 * AppRetentionOS4 — LSPosed anti-kill & AOSP cached-app freezer disabler
 * tailored for HyperOS 4 (OS4.0) / Android 17 (SDK 37).
 *
 * Every target class and method signature below was verified against the
 * device's pulled services.jar, framework.jar, miui-services.jar,
 * miui-framework.jar, and PowerKeeper.apk. All hooks use if-exists lookup
 * and catch Throwable so any future ROM change degrades to a log line
 * instead of a system_server crash/bootloop.
 */
public class MainHook implements IXposedHookLoadPackage {

    private static final String TAG = "[AppRetentionOS4] ";

    private static int okCount = 0;
    private static int skipCount = 0;

    @Override
    public void handleLoadPackage(LoadPackageParam lpparam) {
        if ("android".equals(lpparam.packageName)) {
            okCount = 0;
            skipCount = 0;
            log("Initializing system_server hooks (SDK " + android.os.Build.VERSION.SDK_INT + ")");
            hookAosp(lpparam.classLoader);
            hookHyperOS(lpparam.classLoader);
            log("system_server done: hooked=" + okCount + ", skipped=" + skipCount);
        } else if ("com.miui.powerkeeper".equals(lpparam.packageName)) {
            okCount = 0;
            skipCount = 0;
            log("Initializing PowerKeeper hooks");
            hookPowerKeeper(lpparam.classLoader);
            log("PowerKeeper done: hooked=" + okCount + ", skipped=" + skipCount);
        }
    }

    // -------------------------------------------------------------------------
    // AOSP hooks (services.jar)
    // -------------------------------------------------------------------------
    private void hookAosp(ClassLoader cl) {
        // 1. CachedAppOptimizer — AOSP cached_apps_freezer + compaction
        final String cao = "com.android.server.am.CachedAppOptimizer";
        replaceReturn(cl, cao, "useFreezer", false);
        replaceReturn(cl, cao, "enableFreezer", false, boolean.class);
        replaceReturn(cl, cao, "useCompaction", false);
        hookVoidSafe(cl, cao, "updateUseFreezer", new XC_MethodReplacement() {
            @Override
            protected Object replaceHookedMethod(MethodHookParam param) {
                setFieldIfExists(param.thisObject, "mUseFreezer", false);
                return null;
            }
        });
        replaceVoid(cl, cao, "freezeAppAsyncLSP", "com.android.server.am.ProcessRecord", long.class);
        replaceVoid(cl, cao, "freezeAppAsyncLSP", "com.android.server.am.ProcessRecord");
        replaceVoid(cl, cao, "freezeAppAsyncImmediateLSP", "com.android.server.am.ProcessRecord");
        replaceVoid(cl, cao, "freezeAppAsyncAtEarliestLSP", "com.android.server.am.ProcessRecord");
        replaceVoid(cl, cao, "freezeAppAsyncInternalLSP", "com.android.server.am.ProcessRecord", long.class, boolean.class);
        replaceVoid(cl, cao, "forceFreezeAppAsyncLSP", "com.android.server.am.ProcessRecord");
        replaceVoid(cl, cao, "killFrozenProcess", int.class, String.class, int.class, int.class);

        // 2. ActivityManagerService
        final String ams = "com.android.server.am.ActivityManagerService";
        replaceReturn(cl, ams, "isAppFreezerEnabled", false);
        replaceReturn(cl, ams, "enableAppFreezer", false, boolean.class);
        replaceReturn(cl, ams, "checkExcessivePowerUsageLPr", false,
                long.class, boolean.class, long.class, String.class, String.class, int.class,
                "com.android.server.am.ProcessRecord");
        replaceVoid(cl, ams, "killProcessesWhenImperceptible", int[].class, String.class);
        replaceVoid(cl, ams, "killAllBackgroundProcesses");
        replaceVoid(cl, ams, "killAllBackgroundProcessesExcept", int.class, int.class);

        // 3. ProcessList
        final String pl = "com.android.server.am.ProcessList";
        hookBefore(cl, pl, "freezePackageCgroup", new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) {
                if (param.args.length >= 2 && Boolean.TRUE.equals(param.args[1])) {
                    param.setResult(false);
                }
            }
        }, int.class, boolean.class);
        replaceReturn(cl, pl, "killAppIfBgRestrictedAndCachedIdleLocked", 0L,
                "com.android.server.am.psc.ProcessRecordInternal", long.class);
        replaceVoid(cl, pl, "killAppIfBgRestrictedAndCachedIdleLocked",
                "com.android.server.am.UidRecord");
        replaceVoid(cl, pl, "killProcessesWhenImperceptible", int[].class, String.class, int.class);

        // 4. OomAdjuster (moved to com.android.server.am.psc.* in Android 17)
        final String oa = "com.android.server.am.psc.OomAdjuster";
        replaceReturn(cl, oa, "shouldKillExcessiveProcesses", false, long.class);
        replaceReturn(cl, oa, "getFreezePolicy", false,
                "com.android.server.am.psc.ProcessRecordInternal");
        replaceVoid(cl, oa, "updateAppFreezeStateLSP",
                "com.android.server.am.psc.ProcessRecordInternal",
                int.class, boolean.class, int.class, int.class);

        // 5. PhantomProcessList
        replaceVoid(cl, "com.android.server.am.PhantomProcessList", "trimPhantomProcessesIfNecessary");

        // 6. ActivityManagerConstants
        final String amc = "com.android.server.am.ActivityManagerConstants";
        replaceReturn(cl, amc, "allowTrim", false);
        replaceReturn(cl, amc, "computeTrimCachedApps", 0, int.class, int.class);
        replaceReturn(cl, amc, "computeTrimEmptyApps", 0, int.class);
        hookAfter(cl, amc, "getOverrideMaxCachedProcesses", new XC_MethodHook() {
            @Override
            protected void afterHookedMethod(MethodHookParam param) {
                Object res = param.getResult();
                int current = (res instanceof Integer) ? (Integer) res : 0;
                if (current < 128) {
                    param.setResult(128);
                }
            }
        });

        // 7. RecentTasks
        replaceVoid(cl, "com.android.server.wm.RecentTasks", "trimInactiveRecentTasks");
    }

    // -------------------------------------------------------------------------
    // HyperOS 4 hooks (miui-services.jar / miui-framework.jar)
    // -------------------------------------------------------------------------
    private void hookHyperOS(ClassLoader cl) {
        // 8. PressureStateSettings (PROCESS_CLEANER_ENABLED is non-final in OS4)
        setStaticFieldIfExists(cl, "android.os.spc.PressureStateSettings", "PROCESS_CLEANER_ENABLED", false);

        // 9. MemoryFreezeStubImpl
        final String mfz = "com.android.server.am.MemoryFreezeStubImpl";
        replaceReturn(cl, mfz, "isEnable", false);
        replaceVoid(cl, mfz, "checkAndKill");
        replaceVoid(cl, mfz, "checkAndReclaim", int.class);
        replaceVoid(cl, mfz, "checkAndWriteBack");
        replaceVoid(cl, mfz, "checkUnused");

        // 10. ProcessMemoryCleaner
        final String pmc = "com.android.server.am.ProcessMemoryCleaner";
        replaceReturn(cl, pmc, "scanProcessAndCleanUpMemory", false, long.class);
        replaceReturn(cl, pmc, "cleanUpMemory", false, List.class, long.class);
        replaceVoid(cl, pmc, "killProcessByMinAdj", int.class, String.class, List.class);
        replaceVoid(cl, pmc, "killAppExceedingHeapThreshold", int.class);
        replaceReturn(cl, pmc, "killPackage", 0L,
                "com.miui.server.smartpower.IAppState$IRunningProcess", int.class, String.class);
        replaceReturn(cl, pmc, "killPackage", 0L,
                "com.miui.server.smartpower.IAppState$IRunningProcess", String.class);
        replaceReturn(cl, pmc, "killProcess", 0L,
                "com.miui.server.smartpower.IAppState$IRunningProcess", int.class, String.class);
        replaceReturn(cl, pmc, "killProcess", 0L,
                "com.miui.server.smartpower.IAppState$IRunningProcess", String.class);
        replaceReturn(cl, pmc, "checkAndKillCachedCTSProcess", false,
                "com.miui.server.smartpower.IAppState$IRunningProcess");

        // 11. ProcessPowerCleaner
        final String ppc = "com.android.server.am.ProcessPowerCleaner";
        replaceVoid(cl, ppc, "handleAutoLockOff");
        replaceVoid(cl, ppc, "handleKillAll", "miui.process.ProcessConfig", boolean.class);
        replaceReturn(cl, ppc, "handleKillApp", false, "miui.process.ProcessConfig");
        replaceReturn(cl, ppc, "powerKillProcess", false, "miui.process.ProcessConfig");
        replaceVoid(cl, ppc, "powerFrozenAll");
        replaceVoid(cl, ppc, "handleThermalKillProc", "miui.process.ProcessConfig");
        replaceVoid(cl, ppc, "cleanAllSubProcess");
        replaceVoid(cl, ppc, "killActiveProcess", float.class, int.class, List.class);

        // 12. ProcessKillerIdler
        final String pki = "com.android.server.am.ProcessKillerIdler";
        replaceReturn(cl, pki, "onStartJob", false, JobParameters.class);
        replaceVoid(cl, pki, "schedule", Context.class);

        // 13. SystemPressureController
        final String spc = "com.android.server.am.SystemPressureController";
        replaceVoid(cl, spc, "cleanUpMemory", long.class);
        replaceReturn(cl, spc, "kill", false, "miui.process.ProcessConfig");
        replaceReturn(cl, spc, "powerKillProcess", false, "miui.process.ProcessConfig");
        replaceReturn(cl, spc, "sceneKillProcess", false, "miui.process.ProcessConfig");
        replaceReturn(cl, spc, "killPackage", 0L,
                "com.android.server.am.ProcessRecord", int.class, String.class);
        replaceReturn(cl, spc, "killPackage", 0L,
                "com.android.server.am.ProcessRecord", String.class);
        replaceReturn(cl, spc, "killProcess", 0L,
                "com.android.server.am.ProcessRecord", int.class, String.class);
        replaceReturn(cl, spc, "killProcess", 0L,
                "com.android.server.am.ProcessRecord", String.class);
        replaceVoid(cl, spc, "triggerProcessClean");
        replaceVoid(cl, spc, "cleanAllSubProcess");

        // 14. MemoryStandardProcessControl
        final String mspc = "com.android.server.am.MemoryStandardProcessControl";
        replaceReturn(cl, mspc, "isEnable", false);
        replaceVoid(cl, mspc, "callKillProcess", boolean.class);
        replaceVoid(cl, mspc, "killProcess", boolean.class);
        replaceVoid(cl, mspc, "doClean", Set.class, boolean.class);
        replaceVoid(cl, mspc, "periodicMemoryDetection");
        replaceVoid(cl, mspc, "callPeriodicDetection");
        replaceVoid(cl, mspc, "handleMemPressure", int.class);

        // 15. MiuiMemoryService
        final String mms = "com.android.server.am.MiuiMemoryService";
        replaceVoid(cl, mms, "triggerProcessClean");
        replaceVoid(cl, mms, "triggerElevatedProcessClean");
        replaceVoid(cl, mms, "triggerCriticalProcessClean");
        replaceVoid(cl, mms, "triggerUMMSReclaimRequest");
        replaceVoid(cl, mms, "handleReclaimTrigger", int.class, int.class);

        // 16. MiuiMemReclaimer
        final String mmr = "com.android.server.am.MiuiMemReclaimer";
        replaceVoid(cl, mmr, "performCompaction", String.class, int.class);
        replaceVoid(cl, mmr, "performCompactionNew", String.class, int.class);
        replaceVoid(cl, mmr, "performCompactionLegacy", String.class, int.class);
        replaceVoid(cl, mmr, "performCompactProcesses", int.class);
        replaceVoid(cl, mmr, "runGlobalCompaction", int.class);
        replaceVoid(cl, mmr, "runProcsCompaction", int.class);

        // 17. GameMemoryReclaimer & GameMemoryCleanerDeprecated
        replaceVoid(cl, "com.android.server.am.GameMemoryReclaimer", "reclaimBackground", long.class);
        replaceVoid(cl, "com.miui.server.migard.memory.GameMemoryCleanerDeprecated", "killBackgroundApps");

        // 18. PreloadAppControllerImpl
        final String pac = "com.android.server.am.PreloadAppControllerImpl";
        replaceReturn(cl, pac, "killPreloadApp", 0, String.class);
        replaceVoid(cl, pac, "preloadAppEnqueue", String.class, boolean.class, "miui.process.LifecycleConfig");

        // 19. SmartCpuPolicyManager
        final String scpm = "com.miui.server.smartpower.SmartCpuPolicyManager";
        replaceVoid(cl, scpm, "handleLimitCpuException", int.class);
        replaceReturn(cl, scpm, "isEnableCpuLimit", false);

        // 20. SystemServerImpl & ExtendMImpl
        replaceVoid(cl, "com.android.server.SystemServerImpl", "addMiuiPeriodicCleanerService",
                "com.android.server.wm.ActivityTaskManagerService");
        replaceVoid(cl, "com.android.server.ExtendMImpl", "SetMfzEnable");
        replaceReturn(cl, "com.android.server.ExtendMImpl", "reportLowMemPressureLimit", false, int.class);
    }

    // -------------------------------------------------------------------------
    // PowerKeeper hooks (com.miui.powerkeeper)
    // -------------------------------------------------------------------------
    private void hookPowerKeeper(ClassLoader cl) {
        replaceReturn(cl, "miui.process.ProcessManager", "kill", false, "miui.process.ProcessConfig");
    }

    // -------------------------------------------------------------------------
    // Safe if-exists hook helpers
    // -------------------------------------------------------------------------
    private void replaceVoid(ClassLoader cl, String className, String methodName, Object... paramTypes) {
        hookVoidSafe(cl, className, methodName, XC_MethodReplacement.DO_NOTHING, paramTypes);
    }

    private void replaceReturn(ClassLoader cl, String className, String methodName, Object value, Object... paramTypes) {
        hookVoidSafe(cl, className, methodName, XC_MethodReplacement.returnConstant(value), paramTypes);
    }

    private void hookBefore(ClassLoader cl, String className, String methodName, XC_MethodHook callback, Object... paramTypes) {
        hookVoidSafe(cl, className, methodName, callback, paramTypes);
    }

    private void hookAfter(ClassLoader cl, String className, String methodName, XC_MethodHook callback, Object... paramTypes) {
        hookVoidSafe(cl, className, methodName, callback, paramTypes);
    }

    private void hookVoidSafe(ClassLoader cl, String className, String methodName, XC_MethodHook callback, Object... paramTypes) {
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

    private void setStaticFieldIfExists(ClassLoader cl, String className, String fieldName, Object value) {
        try {
            Class<?> clazz = XposedHelpers.findClassIfExists(className, cl);
            if (clazz == null) {
                skipCount++;
                log("SKIP class missing for field: " + className + "." + fieldName);
                return;
            }
            XposedHelpers.setStaticObjectField(clazz, fieldName, value);
            okCount++;
            log("OK field: " + shortName(className) + "." + fieldName + " = " + value);
        } catch (Throwable t) {
            skipCount++;
            log("SKIP field error " + className + "." + fieldName + ": " + t.getMessage());
        }
    }

    private void setFieldIfExists(Object target, String fieldName, Object value) {
        if (target == null) return;
        try {
            XposedHelpers.setObjectField(target, fieldName, value);
        } catch (Throwable ignored) {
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
