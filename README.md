# AppRetentionOS4

Per-app whitelist LSPosed module (`com.afarhandanu.appretentionos4`) built specifically for **HyperOS 4 (`OS4.0`) / Android 17 (`SDK 37`)**.

## How it works (v1.1)
1. Hooks **`android` (`system_server`)** and **`com.miui.powerkeeper`** — because those are the processes that actually freeze, compact, and kill apps.
2. Includes a built-in **app picker UI** (`MainActivity`) backed by LSPosed's New `XSharedPreferences`.
3. **Unselected apps are bypassed completely** (normal HyperOS 4 / Android 17 kill & freeze behavior, zero battery overhead).
4. **Selected apps are protected** from:
   - AOSP `cached_apps_freezer` (`CachedAppOptimizer`, `ProcessList.freezePackageCgroup`, `psc.OomAdjuster`)
   - AOSP background kills & compaction (`ActivityManagerService`, `CachedAppOptimizer.compactApp`, `ProcessList`)
   - HyperOS 4 cleaners (`MemoryFreezeStubImpl.isMemoryFreezeWhiteList`, `ProcessMemoryCleaner`, `ProcessPowerCleaner`, `SystemPressureController`, `MemoryStandardProcessControl`, `MiuiMemReclaimer`, `PreloadAppControllerImpl`)
   - PowerKeeper (`miui.process.ProcessManager.kill`)
5. Changes in the app picker take effect within ~2 seconds (**no reboot needed** after initial enable).

## Setup
1. Install `AppRetentionOS4-v1.1.apk`.
2. Open **LSPosed** → enable **AppRetentionOS4** → check **System Framework** (`android`) and **PowerKeeper** (`com.miui.powerkeeper`).
3. Reboot once.
4. Open the **AppRetentionOS4** app icon → search & check the app(s) you want to protect (e.g. XXL Woofia).
5. Check LSPosed Logs filtered by `[AppRetentionOS4]` to verify `OK:` hooks and `BLOCK` events.
