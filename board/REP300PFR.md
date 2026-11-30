# STRONG REP300PFR bench record and recovery

Use this procedure on a clearly identified REP300PFR to preserve its original firmware before preparing a NuttX image. Keep the acquisition files, photographs, serial logs and full flash map in a private, per-unit bench directory. Original dumps can contain credentials, device identifiers and per-unit radio calibration.

## Identify the specimen

| Item | Starting evidence | Evidence to record from this unit |
| --- | --- | --- |
| Model and board | REP300PFR and a visually identified MT7628KN reported by the owner | Product label, PCB revision, photographs of both sides and legible component markings |
| CPU and memory | MediaTek documents a MIPS 24KEc and 8 MB of integrated DRAM for the K variant | Silicon revision, boot log, detected RAM, usable RAM and reserved regions |
| SPI NOR | EN25Q16B and 2 MiB are candidates | Flash markings, programmer model, JEDEC ID, chip-specific datasheet, capacity in bytes, supply and I/O voltage, erase geometry |
| Boot and peripherals | Board-specific configuration remains unknown | Bootloader/version, supported recovery and RAM-loading methods, accepted image format, RAM load/entry addresses, UART pins and logic voltage, Ethernet port and external switch/PHY wiring |
| Factory data | Board-specific layout remains unknown | Verified boundaries and erase alignment of bootloader, environment, factory/calibration, MAC records, firmware and writable configuration |

Use the manufacturer's [MT7628 family description](https://www.mediatek.com/products/home-networking/mt7628k-n-a) for SoC features. Establish the flash layout and bootloader behavior from the actual unit. Similar models may use different partition maps.

## Acquire and verify two reads

1. A qualified operator must establish a safe, isolated bench setup before connecting a grounded USB programmer or serial adapter to this mains-powered repeater. Disconnect mains before SPI acquisition. Confirm programmer voltage and board isolation against the actual circuit, including possible back-powering through the clip or serial pins.
2. Identify the chip with a read-only JEDEC query. Record the programmer, software version, connection method and capacity from a matching datasheet. Resolve identification or voltage discrepancies before continuing.
3. Perform two separate, complete read operations into new regular files. Reinitialize the programmer session between reads and record both commands, times and JEDEC results. Copying one read to create the other provides no independent acquisition.
4. Run the verifier on the offline files. The following example uses 2,097,152 bytes and applies only if that capacity was confirmed. Use a new report filename.

```sh
python3 board/verify_dumps.py --capacity 2097152 read-1.bin read-2.bin > verification.json
```

Exit 0 records two equal, full-length SHA-256 digests with nonuniform content. Exit 1 records an evidence mismatch in the JSON report. Exit 2 indicates an input or invocation error on stderr. Compare readable boot banners, per-unit information and the partition inventory against independent observations to detect consistently invalid reads. Preserve both reads, the report and acquisition metadata off-device before proceeding.

## Validate recovery

1. Capture the factory serial boot log through an electrically verified setup. Determine whether the original bootloader offers a documented RAM boot, recovery upload or external recovery route. Verify any bootloader image requirements from this unit.
2. Record the offsets, lengths and hashes of protected regions and which evidence establishes each boundary. Where EEPROM data or MAC records remain ambiguous, preserve the full flash and postpone writes. Record the exact firmware-only target for any future test, including the erase sectors it covers.
3. Qualify recovery using the verified backup on a spare compatible chip for the same unit, or an explicitly authorized restoration rehearsal. Read back the recovered contents and verify them against the backup before first boot. Demonstrate the original firmware running with the original identity and original radio behavior. Label earlier milestones as backup acquisition or recovery planning until restoration has been demonstrated.

## NuttX bring-up

Start with the original bootloader and a RAM-loaded, UART-only image if the bootloader supports that path. Record the image format, load and entry addresses, reserved RAM and UART parameters before creating a linker script or board configuration. The NuttX [Ingenic CI20 port](https://nuttx.apache.org/docs/13.1.0/platforms/mips/jz4780/boards/mips-creator-ci20/index.html) demonstrates this workflow on a different MIPS32 SoC. Its addresses, peripherals and cache geometry belong to that board.

Accept the initial port after repeated cold starts reach a serial banner, a timer interrupt advances the scheduler, and bounded memory tests pass over declared usable RAM. Add Ethernet with RX/TX DMA and cache-coherency checks before enabling the radio. The [NuttX Ethernet bridge](https://nuttx.apache.org/docs/latest/os/networking/bridge.html) needs compatible network-driver interfaces and Ethernet reception for client MAC addresses.

Keep radio TX disabled until the device-specific calibration, regulatory configuration and matching radio firmware have been identified. When RAM loading is unavailable, a validated recovery route and separate authorization for the first write are prerequisites for a flash-based trial. Record the serial transcript, build revision, exact image hash, bytes used and failures for each actual run.

### Simulator and portable core checks

The upstream `sim:bridge` configuration compiled with NuttX `e43bb1657f935c7a3ce67a66d07d060683590b34` and NuttX Apps `726ad87740609eebb14015f0dc5a2c515cf89973`. Inside a QEMU TCG Linux guest with no external NIC, each of two isolated TAP endpoints received both ICMP requests sent from the opposite network namespace. Use the [upstream bridge commands](https://nuttx.apache.org/docs/latest/os/networking/bridge.html#testing-on-the-simulator) inside a disposable Linux VM.

Run the same C test on NuttX by using the enabled NSH `hello` sample as a disposable test application. From the firmware project root, use sibling checkouts named `nuttx` and `apps` in a scratch directory. Install a C toolchain, GNU Make, kconfig-frontends, gperf and genromfs in the build environment.

```sh
# Set scratch to the absolute path of those two checkouts.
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

Run the simulator in the guest and type `hello` in NSH. The test printed `CAPWAP core tests passed`. It exercises a simulated peer. The Mbed TLS adapter and the MT7628KN drivers still need to be integrated into NuttX.

The same C test passed under QEMU user mode with the [Bootlin MIPS32 little-endian musl toolchain](https://toolchains.bootlin.com/releases_mips32el.html), stable 2026.08-1, using `-mips32r2 -EL -static -Os`. The two portable core objects built with `-Os -ffunction-sections -fdata-sections` used 2,212 and 6,012 bytes of text and read-only data reported by `size`. The compiler reported a 17,312-byte static frame for `cw_run`, before called functions or DTLS. These are component measurements. Flash fit and peak RAM require a linked board image and the physical unit.
