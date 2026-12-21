#!/usr/bin/env bash
# Ubuntu 24.04 x86-64. All network daemons run in a diskless, offline KVM guest.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
ims=$(cd "$here/../../../.." && pwd)
if [[ $EUID == 0 || ! -w /dev/kvm || $(uname -m) != x86_64 ]]; then
    echo 'Use an unprivileged x86-64 account with access to /dev/kvm.' >&2
    exit 1
fi
for tool in go git cpio modprobe zstd qemu-system-x86_64 ethtool ip curl; do
    command -v "$tool" >/dev/null || { echo "Missing $tool" >&2; exit 1; }
done
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
work=$PWD
root=$work/root
lab=$root/lab
mkdir -p "$root"/{bin,sbin,usr/bin,usr/lib,lib,lib64,sys,proc,dev,run,tmp,var/tmp,etc,lab}
case ${1:-} in
    --rx) touch "$lab/voice-bearers" ;;
    "") ;;
    *) echo "Usage: $0 [--rx]" >&2; exit 2 ;;
esac
release=$(uname -r)
kernel=/boot/vmlinuz-$release
if [[ ! -r $kernel ]]; then
    apt-get download "linux-image-$release"
    dpkg-deb -x "linux-image-$release"_*.deb kernel
    kernel=$work/kernel/boot/vmlinuz-$release
fi
[[ -r $kernel ]] || { echo "Need a readable kernel matching $release" >&2; exit 1; }

fetch() {
    local repo=$1 rev=$2 dest=$3
    echo "Fetching $repo at $rev"
    git init -q "$dest"
    git -C "$dest" fetch -q --depth 1 "https://github.com/$repo.git" "$rev"
    git -C "$dest" checkout -q --detach "$rev"
}
fetch vectorcore-mobile/vectorcore-hss 38b4ef8be7d91ad59502e7052e85eafaeb3fcb0a hss
fetch vectorcore-mobile/vectorcore-mme bf7293ae7427e6f346fd3145697c58a07d7e8b9a mme
fetch vectorcore-mobile/vectorcore-sgw 9f5912b9dcfab98dfb5d563cff8c67a894bbcc8f sgw
fetch vectorcore-mobile/vectorcore-UPF 66d215d9c1d37a6da6524c522b1160bb0ddf8324 upf
fetch lodestarnetworks/hyperion-mme 6b1106ba30a329c96de5f2f23e09070f99e5b997 sim

echo 'Building the EPC, IMS and radio simulator'
export CGO_ENABLED=1 GOWORK=off
(cd hss && go build -mod=readonly -trimpath -o "$lab/vc-hss" ./cmd/hss)
(cd mme && go build -mod=readonly -trimpath -o "$lab/vc-mme" ./cmd/mme)
(cd sgw && go build -mod=readonly -trimpath -o "$lab/" ./cmd/vectorcore-sgw-{c,u})
(cd upf && go build -mod=readonly -trimpath -o "$lab/" ./cmd/vectorcore-{smf,upf})
(cd "$ims" && go build -mod=readonly -trimpath -o "$lab/" ./cmd/hyperion-ims ./cmd/hyperion-ims-probe)
bash "$here/../build.sh" "$work/sim" "$lab"

# Copy only lab files and the runtime needed by the guest. No disk or host share.
cp "$here"/{guest.sh,provision.py,hss.yaml} "$here/../bearer.py" "$lab"
python3 "$here/configure.py" "$lab"
cp "$here/init.sh" "$root/init"
chmod 700 "$root/init"
cp /usr/bin/busybox "$root/bin/"
ln -s busybox "$root/bin/sh"
cp -a /usr/lib/python3.12 "$root/usr/lib/"
cp /usr/bin/python3.12 "$root/usr/bin/python3"
cp /usr/bin/{ip,curl,bash} /usr/sbin/ethtool "$root/usr/bin/"
ldd "$root"/usr/bin/* "$root"/usr/lib/python3.12/lib-dynload/*.so |
    awk '$2=="=>" && $3~/^\// {print $3} $1~/^\// && $1!~/:$/ {print $1}' |
    sort -u | xargs -r cp --parents -L -t "$root"
for mod in sctp veth tun; do
    modprobe --show-depends "$mod" | awk '/^insmod /{print $2}' | while read -r path; do
        name=$(basename "$path" .zst)
        case "$path" in
            *.zst) zstd -dqfc "$path" > "$root/lib/$name" ;;
            *.ko) cp "$path" "$root/lib/$name" ;;
            *) echo "Unsupported module $path" >&2; exit 1 ;;
        esac
        echo "$name" >> "$root/modules"
    done
done
echo '127.0.0.1 localhost' > "$root/etc/hosts"
(cd "$root" && find . -print0 | cpio -o -0 -H newc --quiet > "$work/initrd")
timeout 150 qemu-system-x86_64 -machine accel=kvm -cpu host -smp 1 -m 1536 \
    -nodefaults -display none -serial stdio -no-reboot -nic none \
    -kernel "$kernel" -initrd initrd -append 'console=ttyS0 quiet panic=1 rdinit=/init' | tee console.log
tr -d '\r' < console.log | grep -Fx 'VectorCore EPC and Hyperion IMS passed'
