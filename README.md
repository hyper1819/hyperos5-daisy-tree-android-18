# HyperOS 5 (Android 18) — Xiaomi Mi A2 Lite (`daisy`) Device & Kernel Tree

**Author & Lead Maintainer:** [Riajul (`hyper1819`)](https://github.com/hyper1819)  
**Target Hardware:** Xiaomi Mi A2 Lite (`daisy` / `daisy_sprout`, Qualcomm MSM8953 Snapdragon 625)  
**Kernel:** `Linux 4.9.337-Zero+` (`Ubuntu Clang 18.1.3`, `#7 SMP PREEMPT`, EROFS + BPF + KernelSU + OrangeFox permanent recovery)
**Release Package:** `HyperOS-5.0.8-Android18-daisy-v46-Release.zip` (`2,238.40 MiB` / `2,347,131,651` bytes)
**System Image:** Single-partition SAR `EROFS` (`-zlz4hc,12`), `0` unlabeled inodes (`7,246` audited)

---

## Hardware & Partition Specifications

| Component | Specification |
| :--- | :--- |
| **SoC** | Qualcomm MSM8953 Snapdragon 625 (14nm LPP, 8x ARM Cortex-A53 @ 2.0 GHz) |
| **GPU** | Adreno 506 (`kgsl-3d0`, `msm-adreno-tz`, HW GLES enabled: `persist.sys.force_sw_gles=0`) |
| **Display** | 5.84" IPS LCD `1080x2280` (`ro.sf.lcd_density=400`, MDSS DSI QRD-SKU3) |
| **Memory** | 3 GB / 4 GB LPDDR3 + `2048 MB` LZ4 zRAM (`swappiness=100`, `extm_on=0`) |
| **Partition Scheme** | Legacy A/B Non-Dynamic System-as-Root (`boot_{a,b}`, `system_{a,b}`, `vendor_{a,b}`) |
| **System Limit** | Exactly `2,543,493,120` bytes (`620,970` blocks @ `4096` B) — zero overflow |
| **Vendor HAL Base** | Android 9/10 QCOM MSM8953 vendor bridged via VNDK 29–34 & VINTF compatibility matrices |

---

## Repository Structure

```text
hyperos5-daisy-tree-android-18/
├── AndroidProducts.mk              # Product lunch target (hyperos_daisy)
├── BoardConfig.mk                  # MSM8953 board config, EROFS limits, boot header & cmdline
├── device.mk                       # Device copy rules, init, VINTF & property layout
├── hyperos_daisy.mk                # Product identity & release-key overrides
│
├── kernel/
│   ├── README.md                   # Kernel 4.9.337 architecture, eBPF bridge & SDM625/Adreno 506 tuning
│   ├── boot/
│   │   └── boot_info.txt           # mkbootimg base (0x80008000), page size (2048), cmdline & header v0
│   ├── configs/
│   │   └── daisy_defconfig         # Authentic 5,081-line kernel config extracted from Image IKCFG_ST
│   ├── dts/
│   │   └── HARDWARE_DTB_AUDIT.md   # Decoded FDT nodes & panel bindings from dtb_1.dtb / dtb_2.dtb
│   └── prebuilt/
│       ├── Image.gz-dtb            # Prebuilt Linux 4.9.337-Zero+ compressed kernel + appended DTB
│       └── dtbs/                   # Primary & secondary QRD-SKU3 device tree blobs
│
├── ramdisk/
│   ├── README.md                   # First-stage & recovery ramdisk layout
│   ├── first_stage_ramdisk/
│   │   └── fstab.qcom              # A/B slot-select EROFS/EXT4/F2FS mount table
│   ├── prop.default                # Boot ramdisk properties
│   └── contexts/                   # Boot-time SELinux file, property, and service contexts
│
├── rootdir/
│   ├── bin/
│   │   └── daisy_init_defaults.sh  # Boot tuning (schedutil, cpu_boost, kgsl-3d0, VM, Device-MAC WiFi, clock heal)
│   └── etc/
│       ├── perfinit.conf           # 2 GB zRAM & dex2oat thread allocation (3/4/2 threads)
│       └── init/                   # Boot .rc manifests (init.rc, init.miui.ext.rc, netbpfload.rc, perfetto.rc)
│
├── configs/
│   ├── props/                      # system.prop, product.prop, system_ext.prop, mi_ext.prop
│   ├── sysconfig/                  # miui_whitelist.xml hidden-API exemptions
│   └── vintf/                      # System VINTF manifest & legacy HAL compatibility matrices (v5–v8, 202404–202604)
│
├── patches/
│   └── ARCHITECTURE_FIXES.md       # Framework, BPF ringbuf, SystemUI ABI, Launcher, Keymaster, Gralloc & WiFi fixes
│
├── flasher/
│   └── META-INF/                   # A/B active-slot TWRP/OrangeFox flasher scripts
│
├── scripts/
│   ├── build_release.py            # Reproducible EROFS image builder, DEX verifier, fsck/xattr auditor & ZIP packager
│   ├── run_elf_audit.py            # Transitive DT_NEEDED & VNDK symbol resolver
│   └── extract_kernel_config.py    # Helper to decompress Image.gz-dtb & dump IKCFG_ST .config + DTB bindings
│
└── docs/
    ├── PORT_BLUEPRINT.md           # Full SAR, Kernel, VINTF & hardware architecture blueprint
    ├── BUILD_REPORT.txt            # Verified fsck.erofs, dump.erofs & SHA-256 build report
    └── ELF_DEPENDENCY_AUDIT.txt    # Binary linkage & VNDK audit output
```

---

## Core Engineering Highlights

1. **Android 18 UI / API 37 Base <-> Linux 4.9 eBPF & `system_server` Bring-Up**
   - Bridged `ConnectivityService` / `LocalNetEventListener` (`BPF_MAP_TYPE_RINGBUF`, unsupported on Linux 4.9) cleanly across `services.jar`, `service-connectivity.jar`, `libservice-connectivity.so`, `init.rc`, and a static AArch64 `bpf_pin_aliases` binary performing `MS_BIND` mounts over `/apex/com.android.tethering` while leaving the Mainline APEX untouched on disk.
2. **Legacy Vendor (`msm8953` Android 9/10) HAL Compatibility**
   - Built fallback shims in `libui.so` (32/64-bit Gralloc Mapper 2.x/3.x), SurfaceFlinger `CONFIG_GROUP` handling, Keymaster 3.0 SPL patch alignment (`android.hardware.keymaster@3.0-impl-qti.so`), Perflock unsupported sysctl cleanup (`perfboostsconfig.xml`), and VNDK 29–34 VINTF matrices.
3. **HyperOS 5 (Android 18 UI / v45) Global SystemUI, WebView, AutoDensity, SchedTune & Display Stability Fixes**
   - Global `daisy_global` / `US` / `global` cust configuration with Global Xiaomi Account (`com.xiaomi.account`), `XiaomiServiceFrameworkGlobal`, `MIUICloudServiceGlobal`, `MIUIThemeManagerGlobal` (preserving Chinese theme icon packs in `precust_theme`), `MIUIFileExplorerGlobal`, `MediaViewerGlobal`, and `MIUIGalleryGlobal` (Via and Google Files removed; Chrome default browser; Home Screen Chrome search widget disabled cleanly in `MiuiHome`).
   - Fixed Google Sign-in `WebView` crash (`webview.apk` ABI flags), `MiuiMms` `"Version error"` (`RegionCheckActivity` bypass), and `Provision` completion.
   - Restored exact `420dpi` (`ro.miui.density.primaryscale=0.805906`, `secondaryscale=0.805906`) across AutoDensity MIUIX apps so Quick Panel, Permission Dialogs, and Themes fit within `1080x2280` with zero right-edge clipping.
   - Eliminated `com.android.phone` background CPU spin (`SatelliteController` ConfigUpdater polling in `telephony-common.jar` + `MiSight`/`MiSightJni` in `miui-framework.jar`), disabled looping `rkpdapp`, synchronized `arm64`/`arm` ART boot images (`boot.art` + `boot-framework-adservices.art`), and enabled `speed` AOT compilation for SystemUI, Camera, FaceLock (`com.miui.face`), Settings, Contacts, and Messages.
4. **v45 Clear Audio, Dual-SIM/WLAN Network, HWC, Touch, Connectivity & Battery Pass (`daisy`)**
   - Fixed speaker crackling/breakup (`AudioOut_D` FastMixer `7,985` underruns / `172.65 ms` jitter -> `0` runtime underruns / `0.36 ms` jitter): updated `vendor.audio_hal.period_size=480` (`10 ms`), `aaudio.mmap_policy=1` / `aaudio.hw_burst_min_usec=10000`, disabled missing `ro.audio.soundfx.dirac=false` and over-driving `vendor.audio.safx.pbe.enabled=false` + `audio.offload.video=false`, added `-2 dB` `wsa-speaker` `RX3 Digital Volume` (`84 -> 82`) headroom in `/vendor/etc/mixer_paths_mtp.xml`, and boosted `/dev/cpuctl/audio/cpu.shares=20480` + `/dev/stune/audio` (`boost=15`, `prefer_idle=1`).
   - Fixed intermittent `Settings -> WLAN` empty list and dual-SIM `OUT_OF_SERVICE` drops: removed invalid `ro.ril.hsxpa=5` / `ro.ril.*` / `pm.sleep_mode=1` / `ro.ril.disable.power.collapse=0` overrides, restored `wifi.supplicant_scan_interval=15`, and normalized `20`/`23-33` network modes to `9,9`.
   - Fixed `mdss_fb_atomic_commit_ioctl: atomic commit failed ret:-22` / `ion_import_fd` flicker by aligning `system` SurfaceFlinger props with `msm8953` QTI `hwcomposer-2-1` (`debug.sf.disable_client_composition_cache=1`, `enable_layer_caching=0`, `predict_hwc_composition_strategy=0`, `auto_latch_unsignaled=0`, `kgsl` `min_pwrlevel=6` `216 MHz` / `default_pwrlevel=4` `400 MHz` / `max_pwrlevel=0` `725 MHz`, `idle_timer=120`) and removing `fb0/idle_time`, `set_idle_timer_ms`, and `set_touch_timer_ms` overrides (`0` atomic commit errors under active UI/USB load).
   - Added `/dev/stune` (`top-app`, `rt`, `touch`, `foreground_window`, `foreground`, `background`) and `/dev/cpuctl` CPU share hierarchy + `on property:vendor.post_boot.parsed=1` hooks so `init.qcom.post_boot.sh` cannot reset VM (`swappiness=80`, `vfs_cache_pressure=60`), `read_ahead_kb=128`, or `schedutil` (`up_rate_limit_us=250`, `down_rate_limit_us=15000`), stripped `init.xiaomi.cammsger.rc` `drop_caches`/`swappiness` overrides, set `bg_apps_limit=24` (`2 GB` `lz4` zRAM), low-latency TCP (`tcp_fastopen=3`, `tcp_tw_reuse=1`, `tcp_low_latency=1`, `tcp_slow_start_after_idle=0`, `net.tcp_def_init_rwnd=60`), `windowsmgr.max_events_per_sec=240`, and `0.35x` animation scales (`0.14%` Launcher jank).
5. **Connectivity & Hardware Precision (`daisy`)**
   - Enforced device WiFi hardware MAC on Kernel 4.9 `wcnss`/`wlan0` via patched AOSP/Common WiFi Resource Overlays (`config_wifi_connected_mac_randomization_supported=false`), tuned `schedutil` + `cpu_boost` + `kgsl-3d0` `msm-adreno-tz`, and added boot-time auto-healing for lockscreen clock formatting.

---

## Building & Extracting

```bash
# 1. Re-extract the 5,081-line kernel .config and inspect FDT bindings
python3 scripts/extract_kernel_config.py \
  --kernel kernel/prebuilt/Image.gz-dtb \
  --dtb kernel/prebuilt/dtbs/dtb_1.dtb

# 2. Rebuild the verified EROFS system.img and flashable ZIP (from configured workspace)
python3 scripts/build_release.py

# 3. Flash system partition to active slot via fastboot
fastboot flash system_b system.img
fastboot reboot
```

---

## Maintainer & Credits

Designed, ported, engineered, and verified on hardware (`daisy`) by **Riajul** ([`@Riajul18-19`](https://github.com/Riajul18-19)).
