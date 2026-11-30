#!/bin/sh
# Build a transient initramfs and exercise the virtual air without host privileges.
set -eu
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
release=${KERNEL_RELEASE:-$(uname -r)}
kernel=/boot/vmlinuz-$release
qemu=${QEMU:-qemu-system-x86_64}
hostapd=${HOSTAPD:-hostapd}
command -v "$qemu" >/dev/null
command -v "$hostapd" >/dev/null
[ -r "$kernel" ] || { echo "cannot read $kernel" >&2; exit 1; }
scratch=$(mktemp -d "${TMPDIR:-${XDG_CACHE_HOME:-$HOME/.cache}}/radio-vm.XXXXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
trap 'exit 1' HUP INT TERM
root=$scratch/root
mkdir -p "$root/bin" "$root/sbin" "$root/dev" "$root/proc" "$root/sys" \
    "$root/run" "$root/tmp" "$root/etc" "$root/var" "$root/lib/firmware" "$root/modules"
ln -s /run "$root/var/run"
ln -s /sbin/dash "$root/bin/sh"
cp "$here/guest-test.sh" "$root/test"
cp "$(command -v busybox)" "$root/bin/busybox"
# Host utilities may come from an unpacked distro package. Keep their real loader paths.
copy_tool() {
    executable=$(command -v "$1")
    cp -L "$executable" "$root/sbin/$2"
    ldd "$executable" > "$scratch/ldd" || grep -q 'not a dynamic executable' "$scratch/ldd"
    if grep -q 'not found' "$scratch/ldd"; then cat "$scratch/ldd" >&2; exit 1; fi
    awk '/=> \// {print $3} /^[[:space:]]*\// {print $1}' "$scratch/ldd" | while read -r lib; do
        mkdir -p "$root$(dirname "$lib")"
        cp -L "$lib" "$root$lib"
    done
}
copy_tool dash dash
copy_tool "$hostapd" hostapd
for cmd in iw ip wpa_supplicant wpa_cli; do copy_tool "$cmd" "$cmd"; done
for db in regulatory.db regulatory.db.p7s; do cp -L "/lib/firmware/$db" "$root/lib/firmware/"; done
for mod in ccm cmac bridge veth mac80211_hwsim; do
    modprobe -S "$release" --show-depends "$mod" >> "$scratch/deps"
done
awk '$1 == "insmod" && !seen[$2]++ {print $2}' "$scratch/deps" | while read -r path; do
    file=${path##*/}
    case "$file" in
        *.ko) cp "$path" "$root/modules/$file";;
        *.ko.zst) file=${file%.zst}; zstd -dc "$path" > "$root/modules/$file";;
        *.ko.xz) file=${file%.xz}; xz -dc "$path" > "$root/modules/$file";;
        *) echo "unsupported module: $path" >&2; exit 1;;
    esac
    printf 'insmod /modules/%s\n' "$file" >> "$root/load"
done
cat > "$root/init" <<'EOF'
#!/bin/sh
export PATH=/sbin:/bin
/bin/busybox --install -s /bin
mount -t devtmpfs dev /dev
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t tmpfs tmp /run
ip link set lo up
if sh -e /load && sh /test baseline; then echo RADIO_GUEST_PASS; else echo RADIO_GUEST_FAIL; fi
poweroff -f
EOF
chmod +x "$root/init"
(cd "$root" && find . -print0 | cpio --quiet -0 -o -H newc) > "$scratch/initrd"
timeout 180 "$qemu" -machine pc,accel=tcg -cpu max -m 768 -smp 2 \
    -nodefaults -no-reboot -display none -serial stdio -nic none \
    -kernel "$kernel" -initrd "$scratch/initrd" -append 'console=ttyS0 rdinit=/init loglevel=3' \
    > "$scratch/serial" 2>&1 || { tail -80 "$scratch/serial" >&2; exit 1; }
tr -d '\r' < "$scratch/serial" | tail -80
tr -d '\r' < "$scratch/serial" | grep -qx RADIO_GUEST_PASS
