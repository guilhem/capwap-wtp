# Virtual radio and independent WTP lab

The first test connects a WPA2 station over a simulated radio to a wired Linux host. The second uses the same endpoints with an independent FreeWTP and a CAPWAP controller. Only the first test has passed.

## Run the virtual-air baseline

On an x86-64 Debian or Ubuntu host, use a readable matching kernel and modules, QEMU with TCG, static BusyBox, dash, iproute2, iw, hostapd, wpasupplicant, kmod, cpio, regulatory.db and standard shell tools. The kernel must support network namespaces, a Linux bridge, veth and mac80211_hwsim. Select an installed, readable kernel with `KERNEL_RELEASE` when the running kernel image is root-only. To use unpacked executables, set `QEMU` and `HOSTAPD` to their absolute paths.

```sh
radio/qemu-baseline.sh
```

The launcher runs as a regular user. It assembles a temporary initramfs under `TMPDIR` (defaulting to the user's cache), then boots QEMU with software emulation, no NIC and no shared host directories. The guest creates two simulated radios, a hostapd AP, a station namespace running wpa_supplicant and a second namespace connected to the AP bridge by veth. Both hosts use static addresses. The launcher removes its initramfs and guest logs on exit and prints the test result to the terminal.

On kernel `7.3.5-x64v3-xanmod1`, QEMU TCG 11.1.1, and hostapd/wpa_supplicant 2.11, the station joined `capwap-lab` and reported `WPA2-PSK`, pairwise `CCMP` and group `CCMP`. It reached the wired host on 192.0.2.1 with three replies. The wired host reached the station on 192.0.2.2 with three replies. The last success marker is `RADIO_GUEST_PASS`. This run exercised the Linux radio stack and ordinary Ethernet bridging.

## Configure the independent FreeWTP

Generate the libconfig file from the exact upstream revision. The renderer retains the upstream radio driver and QoS settings. It advertises Local MAC, local bridging and AES only, selects X.509 control DTLS, and selects the clear CAPWAP data channel for association/EAPOL and keepalives on this isolated lab network. The shared Wi-Fi passphrase is a fixture and belongs only in the station and controller.

```sh
git clone https://github.com/travelping/freewtp.git freewtp
git -C freewtp checkout --detach 8e34c700a65ba873eb06a2591f8d8b21697aaf9a
radio/freewtp-profile.sh freewtp > wtp.conf
```

The generated profile parsed with libconfig 1.7.3. It discovers the controller at 127.0.0.1 and reads `/etc/capwap/ca.crt`, `/etc/capwap/wtp.crt` and `/etc/capwap/wtp.key`. Supply an independently issued lab identity and trusted CA in the guest. The software profile uses one simulated radio, one BSS and a France test configuration.

Three integration dependencies currently prevent this pairing from passing.

| Dependency | Evidence |
| --- | --- |
| Control DTLS | Pinned FreeWTP calls the wolfSSL DTLS 1.0 methods and selects CBC suites. Its certificate callback simply returns the chain verification result. The clean user-space build reached `lib/dtls.c` and failed with wolfSSL 5.9.1 on removed DTLS 1.0 declarations and legacy SHA names. The controller's locked DTLS library also lacks the required ECDHE/AES-GCM suites. [FreeWTP transport](https://github.com/travelping/freewtp/blob/8e34c700a65ba873eb06a2591f8d8b21697aaf9a/lib/dtls.c#L235-L314) · [Controller build and suite evidence](../controller/TRAVELPING.md) |
| Linux kernel interface | The WTP connects to its private netlink family before startup. Its module requires a mac80211 packet hook. Upstream ships patches for Linux 4.4 and 4.8. Its kernel module, a compatible patched wireless stack and modernized DTLS code are prerequisites for running the independent WTP. [Startup](https://github.com/travelping/freewtp/blob/8e34c700a65ba873eb06a2591f8d8b21697aaf9a/src/wtp.c#L1504-L1511) · [Kernel patches](https://github.com/travelping/freewtp/tree/8e34c700a65ba873eb06a2591f8d8b21697aaf9a/kernel-patches) |
| EAPOL in Local Bridging | FreeWTP skips registration of the WLAN in the kernel data path when Add WLAN selects local bridging. Its uplink EAPOL case exists inside that registration's receive hook. Its downlink resolves a registered WLAN before it emits the raw frame. Enabling the hook for all traffic would also forward ordinary client frames. The required change must retain a registration for key exchanges, leave user traffic on the local bridge and deliver downlink EAPOL through the correct BSS. [WLAN registration](https://github.com/travelping/freewtp/blob/8e34c700a65ba873eb06a2591f8d8b21697aaf9a/src/binding/ieee80211/wifi_nl80211.c#L1123-L1145) · [Uplink](https://github.com/travelping/freewtp/blob/8e34c700a65ba873eb06a2591f8d8b21697aaf9a/kmod/netlinkapp.c#L84-L139) · [Downlink](https://github.com/travelping/freewtp/blob/8e34c700a65ba873eb06a2591f8d8b21697aaf9a/kmod/capwap_private.c#L289-L319) |

## Run the interoperability gate

Use a fresh disposable guest with the compatible WTP installed as `wtp`, the matching WTP kernel module, tcpdump and tshark. Start the controller and its data-path service on the guest loopback, ports 5246 and 5247. Configure a single Local MAC / Local Bridging WLAN called `capwap-lab`, channel 1, WPA2-PSK with CCMP, passphrase `capwap-disposable-lab`. Require mutual certificate authentication and DTLS 1.2 with ECDHE-ECDSA or ECDHE-RSA AES-128-GCM on control. Fail closed on an untrusted peer, wrong role or mismatched controller identity. The controller's negative authentication tests complement the traffic assertions below.

```sh
# Inside the disposable VM as guest root
modprobe wtp
modprobe mac80211_hwsim radios=2
radio/guest-test.sh freewtp /absolute/path/to/wtp.conf
```

Use one run per fresh guest. The script records loopback CAPWAP datagrams, waits for the BSS, associates the station, checks the negotiated pairwise and group ciphers, and tests both traffic directions. It requires a matching DTLS 1.2 ServerHello and all four EAPOL-Key message numbers on UDP 5247. It rejects ordinary bridged ping packets observed inside CAPWAP. Keep `/run/capwap-radio-lab/` and controller-side logs from that guest when diagnosing a failure. The current upstream pair has no passing capture.

## Embedded radio backend contract

An embedded backend must relay association requests and EAPOL exchanges to the controller, deliver its responses to the station, install pairwise and group keys, and open the controlled port only when the controller authorizes the station. Verify that an authorized station can reach the wired LAN in both directions through the local bridge. [RFC 5416 Local MAC duties](https://datatracker.ietf.org/doc/html/rfc5416#section-2.2.2)

For each target claimed as supported, record the physical unit and radio revision, the calibration source used by that unit, and measurements under its configured regulatory domain. Test its actual driver and key installation through a controller-managed association. Measure peak RAM under concurrent traffic and management reconnection. The virtual-air result covers the Linux path only.
