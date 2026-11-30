"""Exercise a real CAPWAP-framed DTLS session using OpenSSL as the TLS peer."""

import errno
import os
from pathlib import Path
import selectors
import socket
import struct
import subprocess
import tempfile
import time


CONTROLLER = ("127.0.0.1", 5246)
DATA = ("127.0.0.1", 5247)
DTLS_PREFIX = b"\x01\0\0\0"


def command(*args, cwd):
    subprocess.run(args, cwd=cwd, check=True, capture_output=True)


def credentials(path):
    command("openssl", "req", "-x509", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc",
            "-subj", "/CN=CAPWAP test CA", "-days", "1",
            "-keyout", "ca.key", "-out", "ca.pem", cwd=path)
    for name, host, usage, role, alternative in [
        ("ac", "ac.test", "serverAuth", "18", "\nsubjectAltName=DNS:ac.test"),
        ("wtp", "wtp.test", "clientAuth", "19", ""),
        ("no-role", "ac.test", "serverAuth", None, "\nsubjectAltName=DNS:ac.test"),
    ]:
        extension = "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature"
        extension += f"\nextendedKeyUsage={usage}"
        if role:
            extension += f",1.3.6.1.5.5.7.3.{role}"
        (path / "leaf.ext").write_text(extension + alternative + "\n")
        command("openssl", "req", "-new", "-newkey", "ec",
                "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc",
                "-subj", f"/CN={host}", "-keyout", name + ".key",
                "-out", name + ".csr", cwd=path)
        command("openssl", "x509", "-req", "-days", "1",
                "-in", name + ".csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                "-CAcreateserial", "-extfile", "leaf.ext", "-out", name + ".pem",
                cwd=path)


def packet(message_type, sequence, *elements):
    fields = b"".join(struct.pack("!HH", kind, len(value)) + value
                      for kind, value in elements)
    return bytes.fromhex("0010000000000000") + struct.pack(
        "!IBHB", message_type, sequence, 3 + len(fields), 0) + fields


def element(message, key):
    offset = 16
    while offset + 4 <= len(message):
        kind, length = struct.unpack_from("!HH", message, offset)
        if kind == key:
            return message[offset + 4:offset + 4 + length]
        offset += 4 + length
    raise AssertionError(f"missing element {key}")


def stop(process):
    if process.poll() is None:
        process.terminate()
    try:
        return process.communicate(timeout=2)
    except subprocess.TimeoutExpired:
        process.kill()
        return process.communicate()


def loopback(binary, path, ac_name, expected, server_cert="ac", mutual=True):
    with (socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control,
          socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as data,
          socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as proxy,
          socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server_address,
          selectors.DefaultSelector() as events):
        control.bind(CONTROLLER)
        data.bind(DATA)
        server_address.bind(("127.0.0.1", 0))
        target = server_address.getsockname()
        server_address.close()
        proxy.connect(target)
        server = subprocess.Popen(
            ["openssl", "s_server", "-accept", f"127.0.0.1:{target[1]}",
             "-dtls1_2", "-quiet", "-cipher", "ECDHE-ECDSA-AES128-GCM-SHA256",
             "-cert", server_cert + ".pem", "-key", server_cert + ".key",
             "-CAfile", "ca.pem"] + (["-Verify", "1", "-verify_return_error"] if mutual else []),
            cwd=path, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        host = None
        try:
            # Wait for the child to bind before allowing the client to send its
            # first datagram. A normal bind fails while the server owns the port.
            for _ in range(100):
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                    try:
                        probe.bind(target)
                    except OSError as error:
                        if error.errno != errno.EADDRINUSE:
                            raise
                        break
                if server.poll() is not None:
                    raise AssertionError("OpenSSL failed to start")
                time.sleep(0.02)
            else:
                raise AssertionError("OpenSSL did not bind")
            host = subprocess.Popen(
                [str(binary), "--ac-ip", "127.0.0.1", "--ac-name", ac_name,
                 "--ca", "ca.pem", "--cert", "wtp.pem", "--key", "wtp.key",
                 "--pen", "32473", "--name", "wtp.test", "--serial", "loopback"],
                cwd=path, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            events.register(control, selectors.EVENT_READ, "control")
            events.register(data, selectors.EVENT_READ, "data")
            events.register(proxy, selectors.EVENT_READ, "proxy")
            events.register(server.stdout, selectors.EVENT_READ, "cleartext")
            events.register(host.stderr, selectors.EVENT_READ, "log")

            peer, session_id = None, None
            log, stream = bytearray(), bytearray()
            received = []
            echo_sequences = set()
            ready = False
            fields = ((1, b"\0" * 11 + b"\2"), (4, b"ac.test"),
                      (10, socket.inet_aton("127.0.0.1") + b"\0\0"))
            deadline = time.monotonic() + 8
            while not ready and time.monotonic() < deadline:
                for event, _ in events.select(0.2):
                    if event.data == "control":
                        wire, source = control.recvfrom(65535)
                        if wire.startswith(DTLS_PREFIX):
                            assert peer == source, "WTP changed control source port"
                            proxy.send(wire[4:])
                        else:
                            assert len(wire) >= 16 and wire[8:12] == b"\0\0\0\1"
                            peer = source
                            control.sendto(packet(2, wire[12], *fields), peer)
                    elif event.data == "proxy":
                        control.sendto(DTLS_PREFIX + proxy.recv(65535), peer)
                    elif event.data == "cleartext":
                        stream.extend(os.read(server.stdout.fileno(), 8192))
                        while len(stream) >= 16:
                            size = 13 + int.from_bytes(stream[13:15], "big")
                            if len(stream) < size:
                                break
                            wire = bytes(stream[:size])
                            del stream[:size]
                            kind, sequence = struct.unpack_from("!IB", wire, 8)
                            received.append(kind)
                            response = ()
                            if kind == 3:
                                session_id = element(wire, 35)
                                assert len(session_id) == 16
                                assert element(wire, 29) == b"\x10\0"
                                response = (*fields, (33, bytes(4)), (53, b"\0"),
                                            (30, socket.inet_aton("127.0.0.1")))
                            elif kind == 5:
                                assert element(wire, 31) == b"\xff\x01"
                                response = ((12, b"\x0a\x01"), (16, b"\x01\0\x78"),
                                            (23, b"\0\0\x01\x2c"), (40, b"\x02"),
                                            (2, socket.inet_aton("127.0.0.1")))
                            elif kind == 13:
                                echo_sequences.add(sequence)
                            server.stdin.write(packet(kind + 1, sequence, *response))
                            server.stdin.flush()
                    elif event.data == "data":
                        wire, source = data.recvfrom(65535)
                        assert wire[3] == 8 and wire[14:] == session_id
                        data.sendto(wire, source)
                    elif event.data == "log":
                        log.extend(os.read(host.stderr.fileno(), 4096))
                if expected:
                    ready = b"WTP run\n" in log and len(echo_sequences) == 2
                else:
                    ready = b"WTP waiting 30s before discovery\n" in log
            if expected:
                assert ready and received[:4] == [3, 5, 11, 13], log.decode()
                assert b"ECDHE-ECDSA-WITH-AES-128-GCM-SHA256" in log, log.decode()
            else:
                assert ready and not received and b"WTP run" not in log, log.decode()
        finally:
            if host:
                stop(host)
            stop(server)


if __name__ == "__main__":
    binary = Path("build/capwap-wtp").resolve()
    with tempfile.TemporaryDirectory(prefix="capwap-dtls-", dir="build") as temp:
        path = Path(temp).resolve()
        credentials(path)
        loopback(binary, path, "ac.test", True)
        print("Mutual DTLS 1.2/AES-GCM, Join, Configuration, Data Check and Echo passed")
        loopback(binary, path, "different.test", False)
        loopback(binary, path, "ac.test", False, server_cert="no-role")
        loopback(binary, path, "ac.test", False, mutual=False)
        print("The WTP rejected the wrong AC name, a missing AC role and unilateral DTLS")
