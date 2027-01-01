# AppRetentionOS4

Per-app whitelist LSPosed module (`com.afarhandanu.appretentionos4`) built specifically for **HyperOS 4 (`OS4.0`) / Android 17 (`SDK 37`)**.

## How it works (v1.2)
1. Hooks **`android` (`system_server`)** and **`com.miui.powerkeeper`** — because those are the processes that actually freeze, compact, and kill apps.
2. Includes a built-in **app picker UI** (`MainActivity`) backed by LSPosed's New `XSharedPreferences`.
3. **Unselected apps are bypassed completely** (normal HyperOS 4 / Android 17 kill & freeze behavior, zero battery overhead).
4. **Selected apps are protected** from:
   - **LMKD (`LOW_MEMORY`)**: pins `ProcessList.setOomAdj` & `UFwProcessList.setOomAdj` to `-800` (`PERSISTENT_PROC_ADJ`) so `lmkd` never kills whitelisted apps
   - **HyperOS 4 UMMS (`umms_pressure` / `umms_selfcheck`)**: hooks `ProcessKillerForUMMS` (`shouldSkipKill`, `shouldSkipBySystemCleanWhiteList`, `getCommonKillSkipReason`, `dispatchKill`, `dispatchComponentGroupKills`)
   - **OneKeyClean & HyperOS ProcessManager**: hooks `ProcessPolicy` (`isLockedApplication`, `isInSystemCleanWhiteList`, etc.), `ProcessManagerService`, `ProcessCleanerBase`, and `ProcessKiller`
   - **AOSP `cached_apps_freezer`**: hooks `CachedAppOptimizer`, `ProcessList.freezePackageCgroup`, `psc.OomAdjuster`
   - **AOSP background kills & compaction**: hooks `ActivityManagerService`, `CachedAppOptimizer.compactApp`, `ProcessList`, and `ProcessRecord.killLocked` (background/cleaner safety net; preserves user force-stop & crash/ANR)
   - **HyperOS 4 cleaners**: hooks `MemoryFreezeStubImpl.isMemoryFreezeWhiteList`, `ProcessMemoryCleaner`, `ProcessPowerCleaner`, `SystemPressureController`, `MemoryStandardProcessControl`, `MiuiMemReclaimer`, `PreloadAppControllerImpl`
   - **PowerKeeper**: hooks `miui.process.ProcessManager.kill`
5. Changes in the app picker take effect within ~2 seconds (**no reboot needed** after initial enable).

## Setup
1. Install `AppRetentionOS4-v1.2.apk`.
2. Open **LSPosed** → enable **AppRetentionOS4** → check **System Framework** (`android`) and **PowerKeeper** (`com.miui.powerkeeper`).
3. Reboot once.
4. Open the **AppRetentionOS4** app icon → search & check the app(s) you want to protect (e.g. XXL Woofia).
5. Check LSPosed Logs filtered by `[AppRetentionOS4]` to verify `OK:` hooks and `BLOCK` events.
