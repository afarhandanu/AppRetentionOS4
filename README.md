# AppRetentionOS4

LSPosed module (`com.afarhandanu.appretentionos4`) built specifically for **HyperOS 4 (`OS4.0`) / Android 17 (`SDK 37`)**.

## Why this exists
Original `AppRetentionHook` (`com.hchen.appretention`) hard-gates hooks to exact HyperOS 1/2 and SDK 35, and references the old `OomAdjuster` package path. Every class and method signature in `AppRetentionOS4` was verified directly against pulled HyperOS 4 DEX files (`services.jar`, `miui-services.jar`, `miui-framework.jar`, `PowerKeeper.apk`).

## Key Features
- Disables **AOSP `cached_apps_freezer`** (`CachedAppOptimizer`, `ActivityManagerService`, `ProcessList`, `psc.OomAdjuster`) — fixes background app freeze/relog issues.
- Disables **HyperOS 4 background cleaners** (`MemoryFreezeStubImpl`, `ProcessMemoryCleaner`, `ProcessPowerCleaner`, `ProcessKillerIdler`, `SystemPressureController`, `MemoryStandardProcessControl`, `MiuiMemoryService`, `MiuiMemReclaimer`, `GameMemoryReclaimer`, `GameMemoryCleanerDeprecated`, `PreloadAppControllerImpl`, `SmartCpuPolicyManager`, `ExtendMImpl`, `SystemServerImpl`).
- Sets `PressureStateSettings.PROCESS_CLEANER_ENABLED = false`.
- Hooks `miui.process.ProcessManager.kill` inside `com.miui.powerkeeper`.
- Every hook uses **if-exists** lookup + `try/catch` with `[AppRetentionOS4]` logging in LSPosed logs.

## Scope in LSPosed
- `android` (System Framework / `system_server`)
- `com.miui.powerkeeper` (Battery & Performance)

## Usage
1. Download `AppRetentionOS4-v1.0.apk` from Releases (or Actions artifacts).
2. Install the APK, enable the module in LSPosed, check **System Framework** (`android`) and **PowerKeeper** (`com.miui.powerkeeper`), then reboot.
3. Check LSPosed Logs and filter by `[AppRetentionOS4]` to verify which hooks attached (`OK:`) or skipped (`SKIP:`).
