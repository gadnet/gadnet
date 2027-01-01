#!/bin/bash

export FW_LINUX_FIRMWARE_COMMIT="f97e316775237ca5d46a4bc0614a3073ebec5a9e"

export FW_RPI_NONFREE_COMMIT="e7a3454d5d5983bdb7e9c7d02d8fc21ee8ff0d96"

export FW_URL_KERNEL_BRCM="https://git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git/plain/cypress/cyfmac43455-sdio.bin?id=${FW_LINUX_FIRMWARE_COMMIT}"
export FW_URL_KERNEL_CLM="https://git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git/plain/cypress/cyfmac43455-sdio.clm_blob?id=${FW_LINUX_FIRMWARE_COMMIT}"

export FW_URL_RPI_NONFREE_BRCM="https://github.com/RPi-Distro/firmware-nonfree/raw/${FW_RPI_NONFREE_COMMIT}/debian/config/brcm80211/cypress/cyfmac43455-sdio-standard.bin"
export FW_URL_RPI_NONFREE_NVRAM="https://github.com/RPi-Distro/firmware-nonfree/raw/${FW_RPI_NONFREE_COMMIT}/debian/config/brcm80211/brcm/brcmfmac43455-sdio.txt"
