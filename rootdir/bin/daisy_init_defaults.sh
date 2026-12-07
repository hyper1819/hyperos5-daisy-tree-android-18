#!/system/bin/sh
# Daisy (Mi A2 Lite SDM625) HyperOS 4 Fast-Boot & Play Certification Defaults (v34)

# 1. Instant non-blocking per-boot kernel / VM / I/O / GPU / property baseline
setprop debug.stagefright.ccodec 1
setprop ro.telephony.default_network 9,9
setprop ro.vendor.radio.5g 0
setprop persist.radio.sa.user.enabled 0
setprop persist.sys.5g.indicator0 0
setprop persist.sys.5g.indicator1 0
setprop persist.vendor.radio.flexmap_type dds
setprop persist.vendor.radio.enable_temp_dds false
setprop persist.radio.multisim.config dsds
setprop persist.vendor.radio.multisim.config dsds
setprop ro.surface_flinger.supports_background_blur 0
setprop persist.sys.background_blur_supported false
setprop persist.sys.background_blur_setting 0
setprop persist.sys.background_blur_enable 0
setprop ro.miui.has_real_blur 0
setprop ro.miui.has_blur 0
setprop persist.sys.real_blur_minify 0
setprop persist.sys.computility.cpulevel 2
setprop persist.sys.computility.gpulevel 2
setprop persist.sys.computilityV2.cpulevel 2
setprop persist.sys.computilityV2.gpulevel 2
setprop persist.sys.computilityV2.devicelevel 2
setprop persist.sys.feature.island 1
setprop persist.sys.feature.island.animation true
setprop persist.sys.feature.island.shader false
setprop persist.sys.xring_extm.enable false

# Spoof verified boot state & clean build props via resetprop if root manager binary is present (Play Integrity helper)
for rp in /data/adb/ksu/bin/resetprop /data/adb/ap/bin/resetprop /data/adb/magisk/resetprop /sbin/resetprop /vendor/bin/resetprop; do
    if [ -x "$rp" ]; then
        "$rp" -n ro.boot.verifiedbootstate green 2>/dev/null
        "$rp" -n ro.boot.flash.locked 1 2>/dev/null
        "$rp" -n ro.boot.vbmeta.device_state locked 2>/dev/null
        "$rp" -n ro.boot.veritymode enforcing 2>/dev/null
        "$rp" -n ro.secureboot.lockstate locked 2>/dev/null
        "$rp" -n ro.boot.warranty_bit 0 2>/dev/null
        "$rp" -n ro.warranty_bit 0 2>/dev/null
        "$rp" -n ro.is_ever_orange 0 2>/dev/null
        "$rp" -n ro.build.version.security_patch 2027-01-01 2>/dev/null
        "$rp" -n ro.product.mod_device daisy_global 2>/dev/null
        "$rp" -n ro.miui.build.region global 2>/dev/null
        "$rp" -n ro.vendor.miui.build.region global 2>/dev/null
        "$rp" -n ro.miui.region US 2>/dev/null
        "$rp" -n ro.vendor.miui.region US 2>/dev/null
        "$rp" -n ro.miui.cust_variant global 2>/dev/null
        "$rp" -n ro.vendor.miui.cust_variant global 2>/dev/null
        "$rp" -n ro.vendor.build.type user 2>/dev/null
        "$rp" -n ro.odm.build.type user 2>/dev/null
        "$rp" -n ro.vendor_dlkm.build.type user 2>/dev/null
        "$rp" -n ro.bootimage.build.version.incremental OS5.0.8.0.XBNMIXM 2>/dev/null
        break
    fi
done

apply_daisy_tuning() {
    echo 80 > /proc/sys/vm/swappiness 2>/dev/null
    echo 0 > /proc/sys/vm/page-cluster 2>/dev/null
    echo 60 > /proc/sys/vm/vfs_cache_pressure 2>/dev/null
    echo 32768 > /proc/sys/vm/extra_free_kbytes 2>/dev/null
    echo 16384 > /proc/sys/vm/min_free_kbytes 2>/dev/null
    echo 5 > /proc/sys/vm/dirty_background_ratio 2>/dev/null
    echo 15 > /proc/sys/vm/dirty_ratio 2>/dev/null
    echo 10 > /proc/sys/vm/stat_interval 2>/dev/null

    # Kernel scheduler, SchedTune, cpuctl & eMMC I/O tuning for smooth 60Hz UI on MSM8953
    echo noop > /sys/block/mmcblk0/queue/scheduler 2>/dev/null
    echo 128 > /sys/block/mmcblk0/queue/read_ahead_kb 2>/dev/null
    echo 256 > /sys/block/mmcblk0/queue/nr_requests 2>/dev/null
    echo 0 > /sys/block/mmcblk0/queue/add_random 2>/dev/null
    echo 2 > /sys/block/mmcblk0/queue/rq_affinity 2>/dev/null
    echo 0 > /sys/block/mmcblk0/queue/iostats 2>/dev/null
    echo 70 > /proc/sys/kernel/sched_upmigrate 2>/dev/null
    echo 55 > /proc/sys/kernel/sched_downmigrate 2>/dev/null
    echo 1 > /proc/sys/kernel/sched_autogroup_enabled 2>/dev/null
    echo 1804800 > /sys/devices/system/cpu/cpufreq/schedutil/hispeed_freq 2>/dev/null
    echo 70 > /sys/devices/system/cpu/cpufreq/schedutil/hispeed_load 2>/dev/null
    echo 250 > /sys/devices/system/cpu/cpufreq/schedutil/up_rate_limit_us 2>/dev/null
    echo 15000 > /sys/devices/system/cpu/cpufreq/schedutil/down_rate_limit_us 2>/dev/null
    echo 1 > /sys/devices/system/cpu/cpufreq/schedutil/iowait_boost_enable 2>/dev/null
    echo "0:1804800 1:1804800 2:1804800 3:1804800 4:1804800 5:1804800 6:1804800 7:1804800" > /sys/module/cpu_boost/parameters/input_boost_freq 2>/dev/null
    echo 100 > /sys/module/cpu_boost/parameters/input_boost_ms 2>/dev/null
    echo 1 > /sys/module/cpu_boost/parameters/sched_boost_on_input 2>/dev/null

    # Ensure SchedTune groups exist & boost foreground/UI/touch/audio responsiveness
    if [ -d /dev/stune ]; then
        for g in top-app rt touch audio foreground_window foreground background; do
            mkdir -p "/dev/stune/$g" 2>/dev/null
            chown system:system "/dev/stune/$g" "/dev/stune/$g/tasks" "/dev/stune/$g/cgroup.procs" 2>/dev/null
            chmod 0664 "/dev/stune/$g/tasks" "/dev/stune/$g/cgroup.procs" 2>/dev/null
        done
        echo 15 > /dev/stune/top-app/schedtune.boost 2>/dev/null
        echo 1 > /dev/stune/top-app/schedtune.prefer_idle 2>/dev/null
        echo 20 > /dev/stune/rt/schedtune.boost 2>/dev/null
        echo 1 > /dev/stune/rt/schedtune.prefer_idle 2>/dev/null
        echo 20 > /dev/stune/touch/schedtune.boost 2>/dev/null
        echo 1 > /dev/stune/touch/schedtune.prefer_idle 2>/dev/null
        echo 15 > /dev/stune/audio/schedtune.boost 2>/dev/null
        echo 1 > /dev/stune/audio/schedtune.prefer_idle 2>/dev/null
        echo 10 > /dev/stune/foreground_window/schedtune.boost 2>/dev/null
        echo 1 > /dev/stune/foreground_window/schedtune.prefer_idle 2>/dev/null
        echo 5 > /dev/stune/foreground/schedtune.boost 2>/dev/null
        echo 1 > /dev/stune/foreground/schedtune.prefer_idle 2>/dev/null
        echo 0 > /dev/stune/background/schedtune.boost 2>/dev/null
        echo 0 > /dev/stune/background/schedtune.prefer_idle 2>/dev/null
    fi
    echo 20480 > /dev/cpuctl/top-app/cpu.shares 2>/dev/null
    echo 20480 > /dev/cpuctl/audio/cpu.shares 2>/dev/null
    echo 15360 > /dev/cpuctl/touch/cpu.shares 2>/dev/null
    echo 15360 > /dev/cpuctl/display/cpu.shares 2>/dev/null
    echo 12288 > /dev/cpuctl/foreground_window/cpu.shares 2>/dev/null
    echo 8192 > /dev/cpuctl/foreground/cpu.shares 2>/dev/null
    echo 10240 > /dev/cpuctl/rt/cpu.shares 2>/dev/null
    echo 1024 > /dev/cpuctl/system-background/cpu.shares 2>/dev/null
    echo 512 > /dev/cpuctl/background/cpu.shares 2>/dev/null
    echo 512 > /dev/cpuctl/dex2oat/cpu.shares 2>/dev/null

    # Adreno 506 GPU: 216MHz idle floor, 400MHz default wake, 725MHz peak (zero-flicker stability)
    echo msm-adreno-tz > /sys/class/kgsl/kgsl-3d0/devfreq/governor 2>/dev/null
    echo 6 > /sys/class/kgsl/kgsl-3d0/min_pwrlevel 2>/dev/null
    echo 4 > /sys/class/kgsl/kgsl-3d0/default_pwrlevel 2>/dev/null
    echo 0 > /sys/class/kgsl/kgsl-3d0/max_pwrlevel 2>/dev/null
    echo 120 > /sys/class/kgsl/kgsl-3d0/idle_timer 2>/dev/null
    echo 1 > /sys/class/kgsl/kgsl-3d0/bus_split 2>/dev/null
    echo 1 > /sys/class/kgsl/kgsl-3d0/hwcg 2>/dev/null
    echo 1 > /sys/class/kgsl/kgsl-3d0/preemption 2>/dev/null

    # Low-latency TCP / Wi-Fi / LTE stack tuning
    echo 3 > /proc/sys/net/ipv4/tcp_fastopen 2>/dev/null
    echo 1 > /proc/sys/net/ipv4/tcp_tw_reuse 2>/dev/null
    echo 1 > /proc/sys/net/ipv4/tcp_low_latency 2>/dev/null
    echo 1 > /proc/sys/net/ipv4/tcp_ecn 2>/dev/null
    echo 0 > /proc/sys/net/ipv4/tcp_slow_start_after_idle 2>/dev/null
    echo 1 > /proc/sys/net/ipv4/tcp_no_metrics_save 2>/dev/null
    echo 15 > /proc/sys/net/ipv4/tcp_fin_timeout 2>/dev/null
    echo 2500 > /proc/sys/net/core/netdev_max_backlog 2>/dev/null
    echo 2048 > /proc/sys/net/ipv4/tcp_max_syn_backlog 2>/dev/null
    echo 4194304 > /proc/sys/net/core/rmem_max 2>/dev/null
    echo 4194304 > /proc/sys/net/core/wmem_max 2>/dev/null
    setprop persist.sys.sf.color_saturation 1.1 2>/dev/null
}
apply_daisy_tuning

# Ensure 2GB ZRAM (lz4) for maximum background app retention & lag-free foreground
if [ -b /dev/block/zram0 ]; then
    ZSZ=$(cat /sys/block/zram0/disksize 2>/dev/null)
    if [ "${ZSZ:-0}" -lt 2000000000 ]; then
        swapoff /dev/block/zram0 2>/dev/null
        echo 1 > /sys/block/zram0/reset 2>/dev/null
        echo lz4 > /dev/block/zram0/comp_algorithm 2>/dev/null
        echo 2147483648 > /sys/block/zram0/disksize 2>/dev/null
        mkswap /dev/block/zram0 >/dev/null 2>&1
        swapon -p 32758 /dev/block/zram0 2>/dev/null
    fi
fi

# Normalize any stale 5G/TD-SCDMA preferred_network_mode (e.g. 20/23-33) to native 2G/3G/4G (9,9)
CUR_NET=$(settings get global preferred_network_mode 2>/dev/null)
case "$CUR_NET" in
    *20*|*32*|*33*|*23*|*24*|*25*|*26*|*27*|*28*|*29*|*30*|*31*)
        settings put global preferred_network_mode 9,9 >/dev/null 2>&1
        settings put global preferred_network_mode1 9 >/dev/null 2>&1
        settings put global preferred_network_mode2 9 >/dev/null 2>&1
        ;;
esac

# 2. One-time Settings/PM setup (runs synchronously so oneshot init doesn't kill subshell)
MARKER=/data/system/daisy_v45_init_done
if [ ! -f "$MARKER" ]; then
    pm uninstall --user 0 mark.via.gp >/dev/null 2>&1
    pm uninstall --user 0 com.google.android.apps.nbu.files >/dev/null 2>&1
    pm disable-user --user 0 com.android.rkpdapp >/dev/null 2>&1
    device_config put activity_manager no_kill_cached_processes_post_boot_completed_duration_millis 15000 >/dev/null 2>&1
    SOFTAP_XML=/data/misc_ce/0/apexdata/com.android.wifi/WifiConfigStoreSoftAp.xml
    if [ -f "$SOFTAP_XML" ] && grep -qE 'value="2007"|80211axEnabled.*true|80211beEnabled.*true|name="Band" value="3"' "$SOFTAP_XML" 2>/dev/null; then
        rm -f "$SOFTAP_XML" 2>/dev/null
    fi
    pm enable --user 0 com.miui.face >/dev/null 2>&1
    pm enable --user 0 com.miui.aod >/dev/null 2>&1
    pm enable --user 0 com.xiaomi.account >/dev/null 2>&1
    pm enable --user 0 com.xiaomi.xmsf >/dev/null 2>&1
    pm enable --user 0 com.miui.cloudservice >/dev/null 2>&1
    pm enable --user 0 com.miui.micloudsync >/dev/null 2>&1
    pm enable --user 0 com.miui.mediaviewer >/dev/null 2>&1
    pm enable --user 0 com.android.fileexplorer >/dev/null 2>&1
    pm enable --user 0 com.miui.gallery >/dev/null 2>&1
    pm enable --user 0 com.android.chrome >/dev/null 2>&1
    pm enable --user 0 com.android.webview >/dev/null 2>&1
    pm enable --user 0 com.google.android.trichromelibrary >/dev/null 2>&1
    pm enable --user 0 com.google.android.gms >/dev/null 2>&1
    pm enable --user 0 com.google.android.gsf >/dev/null 2>&1
    pm enable --user 0 com.android.vending >/dev/null 2>&1
    cmd role add-role-holder --user 0 android.app.role.BROWSER com.android.chrome 1 >/dev/null 2>&1
    pm set-default-browser com.android.chrome >/dev/null 2>&1
    settings put system notification_focus_protocol 3 >/dev/null 2>&1
    # AOD disabled by default after flash (feature & Settings toggle remain 100% functional)
    settings put system aod_mode 0 >/dev/null 2>&1
    settings put system aod_tap_to_show_mode 0 >/dev/null 2>&1
    settings put secure aod_mode 0 >/dev/null 2>&1
    settings put secure full_screen_aod_notification 0 >/dev/null 2>&1
    settings put secure doze_enabled 0 >/dev/null 2>&1
    settings put secure doze_always_on 0 >/dev/null 2>&1
    settings put secure doze_tap_gesture 0 >/dev/null 2>&1
    # Play Protect & Google Basic Services defaults
    settings put global package_verifier_enable 1 >/dev/null 2>&1
    settings put global package_verifier_user_consent 1 >/dev/null 2>&1
    settings put global verifier_verify_adb_installs 1 >/dev/null 2>&1
    settings put global upload_apk_enable 1 >/dev/null 2>&1
    # LMKD PSI alignment (do not let device_config disable heaviest-task kill)
    device_config put lmkd_native use_psi true >/dev/null 2>&1
    device_config put lmkd_native kill_heaviest_task true >/dev/null 2>&1
    device_config put lmkd_native thrashing_limit_critical 80 >/dev/null 2>&1
    device_config put lmkd_native swap_free_low_percentage 10 >/dev/null 2>&1
    settings put system screen_brightness_mode 0 >/dev/null 2>&1
    settings put system screen_brightness 128 >/dev/null 2>&1
    settings put system haptic_feedback_enabled 1 >/dev/null 2>&1
    settings put system haptic_feedback_intensity 1 >/dev/null 2>&1
    settings put global background_blur_enable 0 >/dev/null 2>&1
    settings put global disable_window_blurs 1 >/dev/null 2>&1
    settings put system advanced_textures 0 >/dev/null 2>&1
    settings put secure advanced_textures 0 >/dev/null 2>&1
    settings put global advanced_textures 0 >/dev/null 2>&1
    settings put global transition_animation_scale 0.35 >/dev/null 2>&1
    settings put global window_animation_scale 0.35 >/dev/null 2>&1
    settings put global animator_duration_scale 0.35 >/dev/null 2>&1
    settings put system miui_home_animation_rate 2 >/dev/null 2>&1
    settings put global development_settings_enabled 0 >/dev/null 2>&1
    settings put secure user_setup_complete 1 >/dev/null 2>&1
    settings put global device_provisioned 1 >/dev/null 2>&1
    mkdir -p /data/system 2>/dev/null
    touch "$MARKER" 2>/dev/null
elif dumpsys package com.android.systemui 2>/dev/null | grep -q "run-from-apk"; then
    rm -f /data/system/.v43_art_compiled /data/system/.v45_art_compiled 2>/dev/null
fi
if [ ! -f /data/system/.v45_art_compiled ] && [ ! -f /data/system/.v43_art_compiled ]; then
    for p in com.android.systemui miui.systemui.plugin com.miui.home com.miui.face com.android.permissioncontroller com.android.server.telecomui com.android.phone com.miui.aod com.android.camera com.android.settings com.android.contacts com.android.mms com.android.incallui com.android.thememanager; do
        cmd package compile -m speed "$p" >/dev/null 2>&1
    done
    for p in com.android.deskclock com.xiaomi.account com.xiaomi.xmsf com.miui.cloudservice com.miui.securitycenter com.miui.gallery com.miui.mediaviewer com.android.fileexplorer com.miui.miwallpaper com.miui.global.packageinstaller com.android.chrome com.google.android.gms com.android.vending com.android.webview; do
        cmd package compile -m speed-profile "$p" >/dev/null 2>&1
    done
    touch /data/system/.v45_art_compiled 2>/dev/null
fi
apply_daisy_tuning
exit 0
