#!/bin/sh
# PID 1 of the temporary KVM guest only.
[ "$$" = 1 ] && [ -f /lab/guest.sh ] || exit 1
export PATH=/usr/bin:/bin:/sbin
/bin/busybox --install -s /bin
mount -t devtmpfs devtmpfs /dev
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t tmpfs tmpfs /run
if [ -f /modules ]; then
    while read -r mod; do insmod "/lib/$mod"; done < /modules
fi
cd /lab || exit 1
if bash guest.sh; then
    echo 'VectorCore EPC and Hyperion IMS passed'
else
    echo 'Lab failed. Check the last messages from each process.'
    for file in upf smf sgwu sgwc mme hss ims; do
        [ -s "$file.log" ] && tail -n 12 "$file.log"
    done
fi
poweroff -f
