# capwap-wtp

**A lightweight CAPWAP endpoint for Wi-Fi access points with limited RAM and flash.**

`capwap-wtp` implements the device side of CAPWAP, called a Wireless Termination Point (WTP). Run it on Linux to exercise a secure management session, or use the portable C core to bring up an embedded port.

[Run the Linux lab](#run-the-linux-lab) · [Integrate a controller](#integrate-a-controller) · [Port to a device](docs/porting.md)

## Run the Linux lab

From the project root, use a C11 compiler, Make and Python 3.10 or later.

```sh
make test
```

The core suite prints `CAPWAP core tests passed`. The flash-dump verifier tests run afterward.

### Join a test controller over DTLS

Install the Mbed TLS 4.1 LTS development libraries, `pkg-config` and OpenSSL 3 or later. If Mbed TLS is installed in a custom directory, set `PKG_CONFIG_PATH` to its pkg-config directory.

```sh
make test-dtls
```

This builds `build/capwap-wtp` and starts a test controller using temporary certificates. Leave loopback UDP ports 5246 and 5247 free for the test.

> Mutual DTLS 1.2/AES-GCM, Join, Configuration, Data Check and Echo passed

The test also checks that the WTP rejects a wrong controller name, a certificate missing the controller role and a handshake without client authentication. The Linux adapter exercises management and data-channel keepalives with the radio disabled.

<details>
<summary>Reproduce the reference Linux build</summary>

The reference build used GCC 15.2.0 and static libraries from the official Mbed TLS 4.1.2 archive. Its SHA-256 is `392215e5e4846df04e2f4c4516079303bd73edde837d8f3e68fb4d4d7ddf0126`. Configure Mbed TLS with CMake `MinSizeRel`, `ENABLE_TESTING=OFF` and `ENABLE_PROGRAMS=OFF`. Two builds with that toolchain and library build matched byte for byte. [Mbed TLS 4.1.2 release](https://github.com/Mbed-TLS/mbedtls/releases/tag/mbedtls-4.1.2)

</details>

## How traffic flows

![An access controller manages an access point over CAPWAP. Wi-Fi client traffic crosses the access point’s local bridge to the Ethernet LAN.](assets/readme/traffic-flow.svg)

The target design uses CAPWAP Local MAC and Local Bridging. The controller handles WLAN configuration and station admission. The access point handles radio operations and bridges authorized client traffic to its local Ethernet network.

## Integrate a controller

Run `./build/capwap-wtp --help` for the provisioning interface. The WTP takes a trusted CA, the expected controller DNS name, its own certificate and key, a device identity and an enterprise number. Set a controller IPv4 address with `--ac-ip`, or point `--ac-option-file` at DHCP option 138 exported as one IPv4 address per line. With no candidate configured, the WTP broadcasts discovery on its network.

The Travelping patch verifies Local Bridging selection in the controller tests. Its pinned DTLS engine lacks the AES-GCM suites required by this WTP. See the [controller qualification results](controller/TRAVELPING.md) for the exact blocker and acceptance test.

## Port to an embedded device

Implement the [platform callbacks](wtp/session.h) for sockets, DTLS, timers and device operations. The portable core tests passed under NuttX simulation and MIPS32 emulation. The [porting guide](docs/porting.md) covers recovery, board validation and size measurements.

For the radio path, the [Linux radio lab](radio/LAB.md) demonstrates WPA2-PSK/CCMP and two-way forwarding with simulated Wi-Fi. It documents the CAPWAP association and EAPOL work a full AP still needs.

## License

Project code uses the [Apache License 2.0](LICENSE). The Travelping patch follows the [upstream license](https://github.com/travelping/capwap/blob/76dbd075a4bfd7a4b78af6a9d7fc757357bf85ae/LICENSE).
