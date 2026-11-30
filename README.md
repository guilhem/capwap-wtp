# CAPWAP firmware for the STRONG REP300PFR

This project develops a lightweight Wi-Fi access point for the stock STRONG REP300PFR. An operator configures one WLAN from a CAPWAP controller. The device uses Ethernet as its uplink and bridges authorized client traffic onto the wired LAN.

Developers can build the Linux WTP and exercise its management session against an isolated test peer. Bench operators can verify two offline SPI NOR reads before preparing the board port.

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

To see the command-line provisioning options, run `./build/rep-wtp --help`. Supply the trusted CA, AC certificate DNS name, a unique WTP certificate and key, device identity and the enterprise number. With `--ac-option-file`, have the host DHCP client publish option 138 as one IPv4 address per line. With no configured AC candidate, the WTP broadcasts Discovery on the host network. Use an isolated test network for discovery.

The reference build used GCC 15.2.0 and static libraries from the official Mbed TLS 4.1.2 source archive, SHA-256 `392215e5e4846df04e2f4c4516079303bd73edde837d8f3e68fb4d4d7ddf0126`, built with CMake `MinSizeRel` and its demos and tests disabled. Two Linux WTP builds from separate source directories matched byte for byte with that toolchain and library build. [Mbed TLS 4.1.2 release](https://github.com/Mbed-TLS/mbedtls/releases/tag/mbedtls-4.1.2)

## Controller and hardware

| Task | Current evidence |
| --- | --- |
| Qualify the external controller | The patch makes Travelping select Local Bridging for a Local MAC WTP that advertises only that mode. Its pinned DTLS transport has no AES-GCM suite. See [controller qualification](controller/TRAVELPING.md). |
| Test WPA2 and forwarding in Linux | A disposable VM passed WPA2-PSK/CCMP and bidirectional local bridging with simulated radios and hostapd. FreeWTP has separate transport and EAPOL issues to resolve for CAPWAP interoperability. See the [Linux radio lab](radio/LAB.md). |
| Preserve and bring up the board | Identify and read the flash twice, then verify both files with the offline tool. The portable tests passed in NuttX and in MIPS32 emulation. The actual JEDEC ID, bootloader, partition layout, recovery and Wi-Fi remain to be checked on a unit. See the [REP300PFR bench procedure](board/REP300PFR.md). |

## Target traffic flow

```mermaid
flowchart LR
    AC[CAPWAP controller] <-->|"Authenticated management and station admission"| WTP[REP300PFR]
    STA[Wi-Fi station] <-->|WPA2-CCMP| WTP
    WTP <-->|Local Ethernet bridge| LAN[Wired LAN]
```

The project's original code uses [Apache License 2.0](LICENSE). Changes distributed as a patch for Travelping are subject to [Travelping's upstream license](https://github.com/travelping/capwap/blob/76dbd075a4bfd7a4b78af6a9d7fc757357bf85ae/LICENSE).
