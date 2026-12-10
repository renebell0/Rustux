#!/usr/bin/env python3
"""ptrfeed.py — QMP input-send-event pointer injector for `make run`.

Connects to its own QMP unix socket (the keyboard feed holds the
first one for the whole run), completes the capabilities
handshake, then sends absolute pointer moves plus a left-button
press/release every 300ms. input-send-event batches are atomic:
one call is one synchronous frame, so the guest sees ABS_X/ABS_Y
pairs followed by a SYN_REPORT — exactly the record shape a real
virtio-tablet user expects on /dev/input/event1. QEMU drops events
sent before the guest posts eventq buffers, so the feed runs long
enough for the kernel selftest and mousetest's poll window to
catch live ones. Exits when QEMU closes the socket.
"""
import json, os, socket, sys, time

SOCK = os.environ.get("VPTR_SOCK", "/tmp/vptr-qmp.sock")


def qmp(s, cmd):
    s.sendall((json.dumps(cmd) + "\r\n").encode())
    buf = b""
    while b"\r\n" not in buf and b"\n" not in buf:
        chunk = s.recv(4096)
        if not chunk:
            raise OSError("peer closed")
        buf += chunk
    return buf


def move(x, y):
    return {
        "execute": "input-send-event",
        "arguments": {
            "events": [
                {"type": "abs", "data": {"axis": "x", "value": x}},
                {"type": "abs", "data": {"axis": "y", "value": y}},
            ]
        },
    }


def click(down):
    return {
        "execute": "input-send-event",
        "arguments": {
            "events": [
                {"type": "btn", "data": {"button": "left", "down": down}},
            ]
        },
    }


def main() -> None:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    deadline = time.time() + 30
    while True:
        try:
            s.connect(SOCK)
            break
        except OSError:
            if time.time() > deadline:
                sys.exit(1)
            time.sleep(0.05)
    s.settimeout(5)
    try:
        s.recv(4096)  # greeting
        qmp(s, {"execute": "qmp_capabilities"})
        taps = 0
        while taps < 600:
            x = 0x2000 + (taps % 8) * 0x400
            y = 0x1000 + (taps % 8) * 0x200
            qmp(s, move(x, y))
            qmp(s, click(True))
            qmp(s, click(False))
            taps += 1
            time.sleep(0.3)
    except OSError:
        pass
    s.close()


if __name__ == "__main__":
    main()
