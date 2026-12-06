# Copyright (C) 2026 Riajul (Riajul18-19)
# Product Configuration for HyperOS 5 (Android 18) on Xiaomi Mi A2 Lite (daisy)
# SPDX-License-Identifier: Apache-2.0

$(call inherit-product, device/xiaomi/daisy/device.mk)

PRODUCT_NAME := hyperos_daisy
PRODUCT_DEVICE := daisy
PRODUCT_BRAND := Xiaomi
PRODUCT_MANUFACTURER := Xiaomi
PRODUCT_MODEL := Mi A2 Lite

PRODUCT_GMS_CLIENTID_BASE := android-xiaomi

PRODUCT_BUILD_PROP_OVERRIDES += \
    BuildDesc="vnd_dew-user 18 CP2A.260605.016 OS5.0.8.0.XBNMIXM release-keys" \
    DeviceName="daisy" \
    DeviceProduct="daisy"
