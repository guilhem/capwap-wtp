#!/bin/sh
# Run inside a fresh, disposable VM with exactly two hwsim radios.
set -eu
case "${1-}" in
    baseline|freewtp) mode=$1 ;;
    *) echo "usage: $0 baseline | freewtp /absolute/path/to/wtp.conf" >&2; exit 2 ;;
esac
if [ "$mode" = freewtp ]; then
    [ -r "${2-}" ] || { echo "supply the generated WTP profile" >&2; exit 2; }
    command -v wtp >/dev/null
    command -v tcpdump >/dev/null
    command -v tshark >/dev/null
fi
[ "$(id -u)" = 0 ] || { echo "requires guest root" >&2; exit 1; }
[ -d /sys/module/mac80211_hwsim ] || { echo "load two hwsim radios in the guest" >&2; exit 1; }
for phy in phy0 phy1; do
    driver=$(readlink -f "/sys/class/ieee80211/$phy/device/driver")
    [ "${driver##*/}" = mac80211_hwsim ] || { echo "$phy is not a simulated radio" >&2; exit 1; }
done
work=/run/capwap-radio-lab
umask 077
mkdir "$work"
ap_pid=
sta_pid=
capture_pid=
cleanup() {
    if [ -n "$sta_pid" ]; then kill "$sta_pid" 2>/dev/null || :; fi
    if [ -n "$ap_pid" ]; then kill "$ap_pid" 2>/dev/null || :; fi
    if [ -n "$capture_pid" ]; then kill -INT "$capture_pid" 2>/dev/null || :; fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

# Each endpoint has a distinct routing table, so a ping must traverse the AP.
ip netns add radio-sta
ip netns add radio-lan
iw phy phy1 set netns name radio-sta
ip netns exec radio-sta ip link set lo up
ip netns exec radio-lan ip link set lo up
ip link add brwtp type bridge
ip link set brwtp address 02:00:00:28:00:01
ip link add uplink type veth peer name lan0
ip link set lan0 netns radio-lan
ip link set uplink master brwtp
ip link set uplink up
ip link set brwtp up
ip netns exec radio-lan ip link set lan0 up
ip netns exec radio-lan ip addr add 192.0.2.1/24 dev lan0

if [ "$mode" = baseline ]; then
    ap=wlan0
    cat > "$work/hostapd.conf" <<'EOF'
interface=wlan0
bridge=brwtp
driver=nl80211
ssid=rep300-lab
hw_mode=g
channel=1
wpa=2
wpa_passphrase=rep300-disposable-lab
wpa_key_mgmt=WPA-PSK
rsn_pairwise=CCMP
EOF
    hostapd "$work/hostapd.conf" > "$work/ap.log" 2>&1 &
else
    ap=ap01.01
    LC_ALL=C tcpdump -Z root -n -U -i lo -w "$work/capwap.pcap" 'udp port 5246 or udp port 5247' > "$work/capture.log" 2>&1 &
    capture_pid=$!
    waited=0
    until grep -q 'listening on' "$work/capture.log"; do
        if ! kill -0 "$capture_pid" 2>/dev/null || [ "$waited" -ge 5 ]; then
            cat "$work/capture.log" >&2
            exit 1
        fi
        waited=$((waited+1))
        sleep 1
    done
    wtp -c "$2" > "$work/ap.log" 2>&1 &
fi
ap_pid=$!

waited=0
until iw dev "$ap" info 2>/dev/null | grep -q 'ssid rep300-lab$'; do
    if ! kill -0 "$ap_pid" 2>/dev/null || [ "$waited" -ge 60 ]; then
        cat "$work/ap.log" >&2
        echo "AP did not advertise the expected SSID" >&2
        exit 1
    fi
    waited=$((waited+1))
    sleep 1
done
ip link set "$ap" master brwtp
cat > "$work/station.conf" <<'EOF'
ctrl_interface=/run/capwap-radio-lab/ctrl
network={
    ssid="rep300-lab"
    proto=RSN
    key_mgmt=WPA-PSK
    pairwise=CCMP
    group=CCMP
    psk="rep300-disposable-lab"
}
EOF
ip netns exec radio-sta wpa_supplicant -i wlan1 -D nl80211 -c "$work/station.conf" > "$work/sta.log" 2>&1 &
sta_pid=$!
waited=0
until wpa_cli -p "$work/ctrl" -i wlan1 status 2>/dev/null | grep -qx wpa_state=COMPLETED; do
    if ! kill -0 "$sta_pid" 2>/dev/null || [ "$waited" -ge 45 ]; then
        cat "$work/sta.log" >&2
        echo "station did not complete the four-way exchange" >&2
        exit 1
    fi
    waited=$((waited+1))
    sleep 1
done
wpa_cli -p "$work/ctrl" -i wlan1 status > "$work/status"
grep -x pairwise_cipher=CCMP "$work/status"
grep -x group_cipher=CCMP "$work/status"
grep -x key_mgmt=WPA2-PSK "$work/status"
ip netns exec radio-sta ip addr add 192.0.2.2/24 dev wlan1
ip netns exec radio-sta ping -I wlan1 -c 3 -W 2 192.0.2.1
ip netns exec radio-lan ping -I lan0 -c 3 -W 2 192.0.2.2
if [ "$mode" = freewtp ]; then
    kill -INT "$capture_pid"
    wait "$capture_pid"
    capture_pid=
    frames() {
        tshark -n -r "$work/capwap.pcap" -Y "$1" -T fields -e frame.number
    }
    hello=$(frames 'udp.srcport == 5246 && dtls.handshake.type == 2 && dtls.handshake.version == 0xfefd && (dtls.handshake.ciphersuite == 0xc02b || dtls.handshake.ciphersuite == 0xc02f)')
    [ -n "$hello" ] || { echo "missing DTLS 1.2 ECDHE AES-128-GCM ServerHello" >&2; exit 1; }
    for step in 1 2 3 4; do
        key=$(frames "udp.port == 5247 && wlan_rsna_eapol.keydes.msgnr == $step")
        [ -n "$key" ] || { echo "missing CAPWAP EAPOL-Key message $step" >&2; exit 1; }
    done
    data=$(frames 'udp.port == 5247 && icmp')
    [ -z "$data" ] || { echo "client ping appeared in CAPWAP data" >&2; exit 1; }
fi
echo "PASS $mode: WPA2-PSK CCMP and bidirectional local forwarding"
