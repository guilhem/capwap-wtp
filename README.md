# Embedded CAPWAP

Embedded CAPWAP is an open-source firmware project for Wi-Fi access points with limited RAM and flash. A device runs a lightweight Wireless Termination Point (WTP), receives its WLAN configuration from a CAPWAP controller and bridges authorized client traffic to Ethernet.

The Linux prototype exercises the management session with a simulated peer. The portable C core owns CAPWAP framing and session state. Each port provides its own sockets, DTLS, timers and radio operations through the [platform interface](wtp/session.h). NuttX is the first RTOS under evaluation.

## Run the Linux checks

Run from the project root on Linux. The protocol and board tests use a C11 compiler, Make and Python 3.

```sh
make test
```

For the socket test, install the development files for Mbed TLS 4.1 LTS, `pkg-config` and OpenSSL 3 or later. Set `PKG_CONFIG_PATH` to the installation's pkg-config directory if needed. The WTP was built with Mbed TLS 4.1.2. The test binds only loopback UDP ports 5246 and 5247 and generates temporary certificates.

```sh
make
make test-dtls
```

A successful run reports mutual DTLS 1.2/AES-GCM, Join, Configuration, Data Check and Echo. It also verifies rejection of a wrong AC name, a missing AC role and unilateral DTLS. The peer is an OpenSSL-backed test fixture with a clear data-channel keepalive. The Linux WTP reports a disabled radio and rejects WLAN operations that require a radio driver.

To see the command-line provisioning options, run `./build/capwap-wtp --help`. Supply the trusted CA, AC certificate DNS name, a unique WTP certificate and key, device identity and the enterprise number. With `--ac-option-file`, have the host DHCP client publish option 138 as one IPv4 address per line. With no configured AC candidate, the WTP broadcasts Discovery on the host network. Use an isolated test network for discovery.

The reference build used GCC 15.2.0 and static libraries from the official Mbed TLS 4.1.2 source archive, SHA-256 `392215e5e4846df04e2f4c4516079303bd73edde837d8f3e68fb4d4d7ddf0126`, built with CMake `MinSizeRel` and its demos and tests disabled. Two Linux WTP builds from separate source directories matched byte for byte with that toolchain and library build. [Mbed TLS 4.1.2 release](https://github.com/Mbed-TLS/mbedtls/releases/tag/mbedtls-4.1.2)

## Controller integration and porting

| Task | Current evidence |
| --- | --- |
| Qualify the external controller | The patch makes Travelping select Local Bridging for a Local MAC WTP that advertises only that mode. Its pinned DTLS transport has no AES-GCM suite. See [controller qualification](controller/TRAVELPING.md). |
| Test WPA2 and forwarding in Linux | A disposable VM passed WPA2-PSK/CCMP and bidirectional local bridging with simulated radios and hostapd. FreeWTP has separate transport and EAPOL issues to resolve for CAPWAP interoperability. See the [Linux radio lab](radio/LAB.md). |
| Evaluate an RTOS or device port | The portable tests passed in NuttX simulation and MIPS32 emulation. The [porting guide](docs/porting.md) describes the platform boundary, recovery evidence and the first tests for a new board. |

## Target traffic flow

```mermaid
flowchart LR
    AC[CAPWAP controller] <-->|"Authenticated management and station admission"| WTP[Embedded WTP]
    STA[Wi-Fi station] <-->|WPA2-CCMP| WTP
    WTP <-->|Local Ethernet bridge| LAN[Wired LAN]
```

The project's original code uses [Apache License 2.0](LICENSE). Changes distributed as a patch for Travelping are subject to [Travelping's upstream license](https://github.com/travelping/capwap/blob/76dbd075a4bfd7a4b78af6a9d7fc757357bf85ae/LICENSE).
