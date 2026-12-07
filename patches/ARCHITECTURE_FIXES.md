# HyperOS 5 (Android 18 UI / v45) Port Architecture & Engineering Fixes (`daisy`)

**Author:** Riajul (`Riajul18-19`)

All runtime fixes below are implemented reproducibly in `scripts/build_release.py` and `rootdir/bin/daisy_init_defaults.sh`, with full ELF/DEX/SELinux post-build validation.

---

## 1. Kernel 4.9 <-> Android 17 Framework & Native Bridges
- **Connectivity BPF RingBuffer Neutralization**:
  - `services.jar` (`classes.dex`): redirects `service-connectivity.jar` lookup to `/system///////////////////framework/service-connectivity.jar` (exact 60-char preserve-order path).
  - `service-connectivity.jar` (`classes.dex`): patches `ConnectivityService$Dependencies.getLocalNetEventListener` and `LocalNetEventListener$Dependencies.getFileDescriptor` to return `null`.
  - `libservice-connectivity.so`: patches `nativeGetLocalNetAccessRingbufFd` (`0xdfb0`) to return `0` and NOPs `abort()` (`0xf4bc`) inside `LocalNetEventHandler::GetRingbuf()`.
  - `bpf_pin_aliases` (static AArch64 binary) & `init.rc`: pins BPF map aliases and performs `mount(..., MS_BIND)` over `/apex/com.android.tethering` while keeping the Mainline APEX untouched.
- **Display Backlight & SurfaceFlinger (MSM8953 IPS LCD)**:
  - `services.jar` (`classes2.dex`): neutralizes fatal `constrainNitsAndBacklightArrays` throw branches, clamps `LightsService.setBrightness` to legacy 8-bit `[12, 255]`, and enforces native `1080x2280` @ `400 dpi`.
  - `libui.so` (32-bit & 64-bit) & `surfaceflinger`: adds Gralloc Mapper 2.x/3.x fallback paths and `CONFIG_GROUP (7)` interception.
  - Cleared flagship AMOLED `displayconfig` XML overrides from `product/etc/displayconfig/`.
- **Keymaster 3.0 Vendor Alignment**:
  - Aligned `android.hardware.keymaster@3.0-impl-qti.so` SPL checks with `daisy` bootloader/TrustZone.

## 2. HyperOS 4 SystemUI, Plugin, Launcher & Lockscreen Stack
- **ABI-Matched SystemUI + Plugin Stack**:
  - Paired Pandora `MiuiSystemUI.apk` with matching Pandora `MIUISystemUIPlugin.apk` (`VolumeDialogController.setStreamVolume(IIZ)V` and virtual `PluginDependency.get`) to eliminate volume slider `NoSuchMethodError` and Control Center `IncompatibleClassChangeError`.
  - Patched `PromotedNotificationParamUtils.isNotificationPromotedOngoing` (`classes2.dex`) so ordinary notifications do not force Dynamic Island expansion while preserving active media/timer/call island views.
- **MiuiHome & Gesture Navigation**:
  - Unblocked `Lmiui/content/res/ThemeValues;` hidden-API flags (`0x02 -> 0x00` across 22 members at DEX offset `0x71e30b`) in `miui-framework.jar` and whitelisted `com.miui.home`, `miui.systemui.plugin`, `com.miui.miwallpaper`, `com.miui.securitycenter`, and `com.miui.aod` in `miui_whitelist.xml`.
  - Restored verifier-clean `RecentsAnimationListenerImpl.finishController` bytecode in `MiuiHome.apk` (`classes2.dex`), enabled gesture navigation via `Miui-WindowManager-Shell.jar`, and scaled animation flags (`isHighAnimationRate=False`) cleanly for Adreno 506.
- **Lockscreen Clock Editor (`MIUIAod.apk`) & Auto-Heal**:
  - Integrated Pandora `MIUIAod.apk` (`com.android.systemui.action.KEYGUARD_EDITOR`) while disabling AOD on IPS LCD (`doze_always_on=0`, `aod_mode=0`).
  - Added one-time legacy `constant_template_editor_info` auto-heal in `daisy_init_defaults.sh` (`"fontStyle":0` + `"isColonShow":false` + `"isDoubleRow":false` -> `"fontStyle":21,"isColonShow":true,"clockWeight":420`) while keeping user customizations intact.
- **Wallpaper & Telephony**:
  - Restored `GoogleWallpaper.apk` (`android.intent.action.SET_WALLPAPER` resolver) and fitted the default wallpaper cleanly to `1080x2280`.
  - Paired authentic Xiaomi-signed Pandora `InCallUI.apk` (`v40.01.63`).

## 3. Settings WLAN & First-Boot Setup Optimizations
- **WLAN Bottom-Sheet Crash (`Settings.apk`)**:
  - In `classes4.dex` (`WifiConfigController2.initWifiConfigController2`), `mPrivacySettingsSpinner` is left `null` when `config_wifi_connected_mac_randomization_supported=false`. Guarded `+0x0882` (`0x2ad526`, 10 bytes) in-place to eliminate `NullPointerException` on `Spinner.setSelection(int)` when connecting to new WiFi networks, preserving original `APK Sig Block 42` Xiaomi signatures.
- **WiFi Hardware MAC Enforcement (Kernel 4.9 `wcnss` / `wlan0`)**:
  - Patched `config_wifi_connected_mac_randomization_supported` to `false` (`0xffffffff -> 0x00000000`) across `AospWifiResOverlay.apk`, `AospWifiResOverlay_mainline.apk`, `WifiResCommon_Sys.apk`, and `WifiResCommonMainline_Sys.apk`.
  - Enforced `wifi_connected_mac_randomization_enabled=0` and `WifiConfigStore.xml` `MacRandomizationSetting` sanitization at boot so `wlan0` binds using Daisy's genuine Qualcomm hardware MAC.
- **Native First-Boot Setup Optimization**:
  - Switched `pm.dexopt.first-boot=verify`, `pm.dexopt.boot-after-ota=verify`, and offloaded `dalvik.vm.dex2oat-cpu-set=4,5,6,7` so UI/SetupWizard cores `0-3` remain responsive.
  - Applied native `init.rc` `on boot` sysfs writes for `mmcblk0`, VM/zRAM, cpusets, `cpu_boost`, and `kgsl-3d0` before first frame, and guarded one-time `pm grant`/`appops` calls behind `persist.daisy.perms_v26`.

## 4. v42–v45 UI Scaling, WebView, Telephony CPU, HWC Display, Audio & Network Fixes
- **AutoDensity `420dpi` Fix**:
  - `daisy` panel skewed `xdpi`/`ydpi` (`mPPI=457.19`) caused MIUI AutoDensity (`1.2408x`) to force `521dpi` and clip Quick Panel, Permission Dialogs, and Themes on the right edge (`Requested w=1271 > 1080`). Set `ro.miui.density.primaryscale=0.805906` and `ro.miui.density.secondaryscale=0.805906` (`1.24084 * 0.805906 = 1.0`) for crisp native `420dpi` across all MIUIX apps.
- **Google Sign-in WebView Fix**:
  - Cleared `multiArch` & `use32bitAbi` flags in `webview.apk` (`WebView 150.0.7871.63`) so `MinuteMaidActivity` and all webview sign-in flows render cleanly.
- **Messaging & Provisioning**:
  - Patched `MiuiMms.apk` to bypass `RegionCheckActivity` ("Version error") and `Provision.apk` to finish cleanly without missing setup wizard hooks.
- **Telephony & MiSight CPU Spin Elimination + ART Sync**:
  - Short-circuited `SatelliteController.*ViaConfigupdater` polling in `telephony-common.jar` and `MiSightImpl.sendEvent` / `MiSight.sendEvent` in `miui-framework.jar`, disabled looping `com.android.rkpdapp` (`remote_provisioning.enable_rkpd=false`), and recompiled matching `arm64`/`arm` `boot.art` + `boot-framework-adservices.art` boot images (zero `dex2oat` mismatch fallback).
- **Camera, FaceLock, Launcher & App Compatibility (`<18` + `18`)**:
  - Disabled Chrome search widget in `MiuiHome.apk` (`classes.dex`), enabled SurfaceFlinger layer caching, pre-compiled `com.miui.face`, `com.android.camera`, `com.android.settings`, `com.android.contacts`, `com.android.mms`, `com.android.server.telecomui`, `com.android.systemui`, and `miui.systemui.plugin` with `-m speed`, and verified installation of legacy (`targetSdk 24`–`34`) through Android 18 (`targetSdk 37`) APKs.
- **v45 Clear Speaker Audio & Dual-SIM/WLAN Stability Fix**:
  - Eliminated `AudioOut_D` FastMixer underruns/jitter (`7,985` underruns / `172.65 ms` max jitter -> `0` post-init underruns / `0.36 ms` max jitter) by setting `vendor.audio_hal.period_size=480`, `aaudio.mmap_policy=1` / `aaudio.mmap_exclusive_policy=1` / `aaudio.hw_burst_min_usec=10000`, disabling missing `ro.audio.soundfx.dirac=false`, speaker-distorting `vendor.audio.safx.pbe.enabled=false`, and `audio.offload.video=false`, adding `-2 dB` `wsa-speaker` `RX3 Digital Volume` (`84 -> 82`) anti-clipping headroom in `/vendor/etc/mixer_paths_mtp.xml`, and prioritizing `/dev/cpuctl/audio/cpu.shares=20480` + `/dev/stune/audio` (`schedtune.boost=15`, `prefer_idle=1`).
  - Restored stable Dual-SIM registration and populated `Settings -> WLAN` scan lists by removing invalid `ro.ril.hsxpa=5` / `ro.ril.*` / `pm.sleep_mode=1` / `ro.ril.disable.power.collapse=0` overrides, restoring `wifi.supplicant_scan_interval=15`, and normalizing stale `20` / `23-33` network modes to `9,9`.
- **v44 Zero-Flicker HWC, SchedTune, GPU, Multitasking, Touch & Connectivity Optimization**:
  - Aligned `system/build.prop` with `msm8953` QTI `hwcomposer-2-1` (`debug.sf.disable_client_composition_cache=1`, `enable_layer_caching=0`, `predict_hwc_composition_strategy=0`, `auto_latch_unsignaled=0`) and removed conflicting SF idle/touch/app duration overrides and `fb0/idle_time` writes, eliminating `mdss_fb_atomic_commit_ioctl: atomic commit failed ret:-22` / `ion_import_fd` screen flicker (`0` atomic errors under active USB + UI stress).
  - Created `/dev/stune/{top-app,rt,touch,foreground_window,foreground,background}` cgroups and `/dev/cpuctl` CPU share hierarchy (`top-app=20480`, `touch/display=15360`, `background=512`), hooked `on property:vendor.post_boot.parsed=1` so `init.qcom.post_boot.sh` cannot reset VM (`swappiness=80`, `vfs_cache_pressure=60`), eMMC `read_ahead_kb=128`, `schedutil` (`up_rate_limit_us=250`, `down_rate_limit_us=15000`), or Adreno 506 `kgsl-3d0` (`216` idle floor / `400` wake / `725 MHz` peak, `idle_timer=120`).
  - Stopped `init.xiaomi.cammsger.rc` from resetting `swappiness` to `100` or triggering `drop_caches`, aligned `perfinit.conf` + `mcd_default.conf` (`swappiness=80`, `2 GB` `lz4` zRAM) with `bg_apps_limit=24`, ran `daisy_init` ART compilation synchronously without subshell termination, enabled low-latency TCP (`tcp_fastopen=3`, `tcp_tw_reuse=1`, `tcp_low_latency=1`, `tcp_slow_start_after_idle=0`, `net.tcp_def_init_rwnd=60`), kept `persist.sys.sf.color_saturation=1.1`, and tuned `windowsmgr.max_events_per_sec=240` + `0.35x` animation scales.

- **v46 Default Wallpaper, Candy Ringtone, Louder Zero-Breakup Speaker, Colorful About UI, Minimal Google + Gemini (`targetSdk=37`) & Smaller ZIP**:
  - Updated default Home/Lock/Framework wallpapers across `/system/etc/wallpaper_defaults/`, `/product/media/theme/default/`, `/product/media/wallpaper/`, `precust_theme`, and `framework-res.apk` to the custom `1080x2280` blue 3D capsule wallpaper, clearing stale `/data/system/users/0/wallpaper*` caches cleanly in `update-binary`.
  - Configured `Candy.ogg` (`ro.config.ringtone=Candy.ogg`, `ro.config.ringtone_2=Candy.ogg`, and MediaStore URI lookup in `daisy_init_defaults.sh` for both SIM 1 and SIM 2).
  - Made speaker output louder and eliminated compressed-offload breakup by raising `wsa-speaker` `RX3 Digital Volume` (`82 -> 87`), setting `audio.offload.disable=true`, `audio.deep_buffer.media=true`, `persist.vendor.audio.fluence.speaker=false`, `persist.vendor.audio.power.save.setting=0`, and keeping `vendor.audio_hal.period_size=480` (`HAL frame count: 480` + DeepBuffer `1920`, `0` post-init FastMixer errors/overruns).
  - Replaced `Settings.apk`'s `device_lite_bg*.webp` (Light & Dark modes) with vibrant multi-lobe HyperOS 5 aurora gradients while preserving authentic Xiaomi platform v2/v3 signing (`transplant_signing_block`).
  - Integrated minimal `Google` (`com.google.android.googlequicksearchbox` `17.80.14.ve.arm64`, `targetSdk=37`, `base.apk` + `split_config.xxhdpi.apk` omitting optional 70 MB offline Lens ML) and `Gemini` (`com.google.android.apps.bard` `1.0.1029085851`, `targetSdk=37`) into `/product/app/`, compacted & zeroed unused blocks in `vendor.img` (`432M`), pruned unused emulator/dead libs and `com.android.virt.apex` (`89 MB`, guarded in `framework.jar` & `services.jar`), and losslessly compressed `.dex` in background MIUI APKs with original certs preserved — reducing total release ZIP size by ~69 MB (`2,307 MiB -> 2,238.40 MiB`) with zero removed features.

## 5. Verification Discipline
- Every patched APK keeps original signing intact where required and passes `zipfile.ZipFile(apk).testzip() is None`.
- Every modified `.dex` file undergoes full header, SHA-1, Adler32, bounds, and strict UTF-16 `string_ids` ordering validation (`verify_dex_bytes()`).
- Output `system.img` is audited end-to-end with `fsck.erofs` (0 errors) and `dump.erofs` (7,246 inodes, 0 unlabeled SELinux files).
