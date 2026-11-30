# Port the WTP to a small network device

Start with the portable C session and the network and radio drivers available on your target. A port can first demonstrate authenticated management over Ethernet, then add a local Wi-Fi access point and bridge.

## Connect the platform

Implement the target's callbacks in `struct cw_io` and provide its actual identity and radio capabilities through `struct cw_identity`. The session needs datagram I/O, IPv4 address information, monotonic time, secure random bytes and a way to close all channels. Preserve peer certificate validation and client authentication when adapting the Linux DTLS transport. A radio backend must validate and apply the whole request before reporting success. See the [session interface](../wtp/session.h) and [Linux transport](../wtp/linux.c).

The current interface covers the management session, data-channel keepalives and configuration callbacks. Full AP support also requires shared CAPWAP data-channel handling and platform callbacks for relaying 802.11 association and EAPOL traffic. See the [radio backend requirements](../radio/LAB.md#embedded-radio-backend-contract).

For NuttX, the upstream L2 bridge requires compatible network drivers on both ports and Ethernet reception of frames addressed to associated stations. Configure the IP address on the bridge. Test forwarding with the Wi-Fi interface in AP mode. [NuttX Ethernet bridge and simulator commands](https://nuttx.apache.org/docs/latest/os/networking/bridge.html)

## Reproduce the simulator evidence

The portable core at project revision `3d2d8c0` ran as a NuttX application with a simulated CAPWAP peer. The validated source revisions were NuttX `e43bb1657f935c7a3ce67a66d07d060683590b34` and NuttX Apps `726ad87740609eebb14015f0dc5a2c515cf89973`. Inside a QEMU TCG Linux guest with no external NIC, the upstream `sim:bridge` configuration also forwarded both ICMP requests in each direction between two isolated TAP endpoints.

Use fresh, disposable sibling checkouts named `nuttx` and `apps` at those revisions. Install a C toolchain, GNU Make, kconfig-frontends, gperf and genromfs. From the WTP project root, set `scratch` to the absolute directory containing the checkouts. The commands replace the disposable NSH `hello` sample with the WTP core test.

```sh
cp wtp/capwap.[ch] wtp/session.[ch] "$scratch/apps/examples/hello/"
cp tests/test_capwap.c "$scratch/apps/examples/hello/hello_main.c"
sed -i '/^MAINSRC = hello_main.c/a CSRCS = capwap.c session.c' \
  "$scratch/apps/examples/hello/Makefile"
cd "$scratch/nuttx"
tools/configure.sh -l sim:bridge
kconfig-tweak --file .config --set-val EXAMPLES_HELLO_STACKSIZE 65536
kconfig-tweak --file .config --disable NDEBUG
make -j8
```

Start the simulator in the guest and run `hello` in NSH. The expected output is `CAPWAP core tests passed`. To test the bridge separately, follow the upstream TAP and network-namespace procedure linked above.

The same core test passed under QEMU user mode with Bootlin's MIPS32 little-endian musl toolchain, stable 2026.08-1, using `-mips32r2 -EL -static -Os`. With `-Os -ffunction-sections -fdata-sections`, `size` reported 2,212 bytes of text and read-only data for the codec and 6,012 bytes for the session. The compiler reported a 17,312-byte static stack frame for `cw_run`, before callees and DTLS. Measure these again at the revision you ship. The linked image and peak memory under traffic determine hardware fit. [Bootlin MIPS32 little-endian toolchains](https://toolchains.bootlin.com/releases_mips32el.html)

## Preserve and qualify a physical target

1. Record the PCB revision, SoC, available RAM, flash capacity, bootloader, accepted image format, recovery method, UART settings and driver provenance from the actual unit. Identify bootloader, environment, credentials, MAC addresses and radio calibration regions by offset, length and erase geometry. Keep per-unit records and original dumps private.
2. For external SPI NOR acquisition, disconnect power and establish safe electrical isolation, supply voltage and I/O levels before attaching a programmer. Read the JEDEC ID and verify capacity against the chip datasheet. Perform two separate full reads into new files, restarting the programmer session between them. Record both commands, times and device identifiers.
3. From the project root, run the offline verifier below with `capacity_bytes` set to the verified chip capacity. Use a new report file. Exit 0 records matching, full-length, nonuniform reads and their SHA-256 digests. Exit 1 reports a mismatch in JSON. Exit 2 reports an input or invocation error. Cross-check recognizable boot or per-unit data against independent observations and retain an off-device copy.

   ```sh
   python3 tools/verify_dumps.py --capacity "$capacity_bytes" read-1.bin read-2.bin > verification.json
   ```

4. Use a documented RAM boot if available. Before overwriting the original firmware, demonstrate restoration on a spare compatible chip for this unit or during an explicitly authorized recovery rehearsal. Verify the full restored image before first boot, then confirm the original identity and radio behavior. Keep protected erase sectors out of the firmware update range.
5. Record a cold boot, working timer and scheduler, usable RAM, Ethernet RX/TX and DMA coherency where applicable. Establish CAPWAP/DTLS over Ethernet and measure working memory during handshakes and reconnection. Enable radio transmission after verifying calibration, firmware provenance and applicable frequency and power settings. Test AP association, forwarding and recovery on the physical device. Record the tested image hash, measurements and limitations.
