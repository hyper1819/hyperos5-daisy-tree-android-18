# HyperOS 5 (Android 18) — Xiaomi Mi A2 Lite (`daisy`)

**Maintainer:** Riajul (`hyper1819`)  
**Kernel:** Linux `4.9.337-Zero+` (KernelSU + OrangeFox built-in)  
**Target:** Xiaomi Mi A2 Lite (`daisy` / MSM8953 Snapdragon 625)

Clean, daily-driver tuned HyperOS 5 (Android 18 UI / `2027-01-01` SPL / Daifuku `EasterEgg` on API 37 Kernel 4.9 base) build for Xiaomi Mi A2 Lite (`daisy`). Includes Chrome as the default browser (Via removed), Global Xiaomi Account & Xiaomi viewers (Gallery, FileExplorerGlobal, MediaViewerGlobal; Google Files removed), AOD toggle (off by default), Play Protect & Google Basic Services enabled, fixed ART `boot-framework-adservices` + `.vdex`, and `2 GB` LZ4 zRAM.

---

## Release Checksums (Latest Local Build)
- **ROM Package (`HyperOS-5-Android18-daisy-Release-Final.zip`, `2,414,047,306` bytes):**  
  `SHA-256: 7b891b6998b192c571e8255daadfd48eccbada4b8364824034b184960a345a17`
- **Previous v4.0.0.21 Archive (Google Drive):**  
  [Download v4.0.0.21 from Google Drive](https://drive.google.com/file/d/1vbNp_KbIblFwKcF5qGcQ8iCwy9N20nd0/view?usp=sharing)  
  `SHA-256: 42bb6d49b6608dd60ff3f1509c15a6078235ef89e825e6bcf263b54f07fead6d`

---

## Clean Installation Guide

Reboot your phone into **Fastboot Mode** (`Vol Down + Power`) and run these commands in order:

```bash
# 1. Wipe userdata cleanly before flashing recovery & ROM
fastboot -w

# 2. Flash OrangeFox recovery/boot to both A/B slots
fastboot flash boot_a orangefox.img
fastboot flash boot_b orangefox.img

# 3. Reboot straight into OrangeFox Recovery
fastboot reboot
```

Once inside **OrangeFox Recovery**:

4. Tap the **Wipe (Trash icon)** → **Format Data** → type `yes` and confirm.
5. Open **Menu / Settings** in OrangeFox → turn on **ADB Sideload**, then run on your PC:
   ```bash
   adb sideload HyperOS-5-Android18-daisy-Release-Final.zip
   ```
6. Reboot to System. First boot takes ~60–90 seconds.

---

## What's Fixed in This Release
- Fixed Settings WLAN crash (`WifiConfigController2` null `Spinner.setSelection`) when tapping WiFi networks to enter a password.
- Fixed slow/laggy first-boot setup (`pm.dexopt.first-boot=verify`, `dex2oat` offloaded to cores `4-7`, native `on boot` sysfs CPU/GPU/eMMC/VM writes).
- Fixed Volume UI, Control Center, Dynamic Island notification trigger, Lockscreen clock (`:`) + Editor, Wallpaper picker, WiFi Device-MAC, and Call UI stability.
