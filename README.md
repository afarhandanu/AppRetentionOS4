# AppRetentionOS4

Per-app whitelist LSPosed module (`com.afarhandanu.appretentionos4`) built specifically for **HyperOS 4 (`OS4.0`) / Android 17 (`SDK 37`)** to prevent background app kills, freezing, compaction, and relogs.

## Requirements
- **HyperOS 4 (`OS4.0`) / Android 17 (`SDK 37`)**
- Root (KernelSU / Magisk / APatch) + **LSPosed** (with New `XSharedPreferences` support)

## How It Works (v1.2)
1. Hooks **`android` (`system_server`)** and **`com.miui.powerkeeper`** — the processes responsible for freezing, compacting, OOM-scoring, and killing background apps.
2. Includes a built-in **app picker UI** (`MainActivity`) backed by LSPosed's New `XSharedPreferences`.
3. **Unselected apps are bypassed completely** — normal HyperOS 4 / Android 17 memory management stays intact with zero extra battery overhead.
4. **Selected apps are protected** from:
   - **LMKD (`LOW_MEMORY`)**: pins `ProcessList.setOomAdj` & `UFwProcessList.setOomAdj` to `-800` (`PERSISTENT_PROC_ADJ`) before `LMK_PROCPRIO` is sent to `lmkd` (with UID tracking from `OomAdjuster.applyOomAdjLSP`).
   - **HyperOS 4 UMMS (`umms_pressure` / `umms_selfcheck`)**: hooks `ProcessKillerForUMMS` (`shouldSkipKill`, `shouldSkipBySystemCleanWhiteList`, `getCommonKillSkipReason`, `dispatchKill`, `dispatchComponentGroupKills`).
   - **OneKeyClean & HyperOS ProcessManager**: hooks `ProcessPolicy` (`isLockedApplication`, `isLockedApplicationForUserId`, `isInSystemCleanWhiteList`, `isInAppProtectList`, `isInProcessStaticWhiteList`, `isInSecretlyProtectList`), `ProcessManagerService`, `ProcessCleanerBase`, and `ProcessKiller`.
   - **AOSP `cached_apps_freezer`**: hooks `CachedAppOptimizer`, `ProcessList.freezePackageCgroup`, and `psc.OomAdjuster` (`getFreezePolicy`, `updateAppFreezeStateLSP`).
   - **AOSP background kills & compaction**: hooks `ActivityManagerService`, `CachedAppOptimizer.compactApp`, `ProcessList`, and `ProcessRecord.killLocked` (background/cleaner safety net that still allows user force-stop, swipe-close, crash/ANR, and app updates).
   - **HyperOS 4 memory/power cleaners**: hooks `MemoryFreezeStubImpl.isMemoryFreezeWhiteList`, `ProcessMemoryCleaner`, `ProcessPowerCleaner`, `SystemPressureController`, `MemoryStandardProcessControl`, `MiuiMemReclaimer`, and `PreloadAppControllerImpl`.
   - **PowerKeeper**: hooks `miui.process.ProcessManager.kill`.
5. Changes in the app picker take effect within ~2 seconds (**no reboot needed** after initial enable).

## Setup
1. Download and install `AppRetentionOS4-v1.2.apk` from [Releases](https://github.com/afarhandanu/AppRetentionOS4/releases).
2. Open **LSPosed** → enable **AppRetentionOS4** → check **System Framework** (`android`) and **PowerKeeper** (`com.miui.powerkeeper`).
3. Reboot once.
4. Open **AppRetentionOS4** → search & check the app(s) you want to protect.
5. *(Recommended)* Set the target app's battery saver to **No restrictions** in MIUI/HyperOS App Info.

> **Upgrading**: Starting from `v1.2`, builds use the persistent `debug.keystore` in this repository so future updates share the same signature and can be installed directly over previous versions without uninstalling or resetting LSPosed scope.

## Verification & Useful ADB Commands
Check hook status and active blocks in LSPosed logs:
```bash
adb shell su -c 'grep AppRetentionOS4 /data/adb/lspd/log/modules_*.log | grep -v "BLOCK "'
adb shell su -c 'grep AppRetentionOS4 /data/adb/lspd/log/modules_*.log | grep -E "BLOCK |PIN "'
```

Check why a specific app was last killed (to verify no `LOW_MEMORY`, `OneKeyClean`, or `umms_*` kills remain):
```bash
adb shell dumpsys activity exit-info <package_name>
```

Optional Doze / background exemption via ADB:
```bash
adb shell dumpsys deviceidle whitelist +<package_name>
adb shell cmd appops set <package_name> RUN_IN_BACKGROUND allow
adb shell cmd appops set <package_name> RUN_ANY_IN_BACKGROUND allow
```

## Building Locally
No Gradle required — requires JDK 17 and Android SDK (`build-tools` + `platforms`):
```bash
export ANDROID_HOME=/path/to/android-sdk
./build-apk.sh
```
The signed APK is output to `dist/AppRetentionOS4-v1.2.apk`.
