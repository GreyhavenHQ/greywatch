#!/usr/bin/env python3
"""Use up the kernel's network buffers (mbufs) for a fixed time. Test tool.

Opens Unix socket pairs with large buffers, writes to each until it is full
and reads nothing, so the data stays in kernel mbufs. A child process holds
the sockets; the parent kills it after HOLD seconds, which frees all of it.

usage: mbuf_fill.py HOLD_SECONDS MAX_MEGABYTES [small]
With "small", it sends 1-byte datagrams: each one uses a full small mbuf, so
the small-mbuf class (packet headers) runs out, not the cluster classes.
Run it only on a test machine: all network traffic of the machine can stop
while it holds the buffers.
"""
import os, signal, socket, sys, time

hold = float(sys.argv[1])
limit = int(sys.argv[2]) << 20
BUF = 2 << 20
small = len(sys.argv) > 3 and sys.argv[3] == "small"
kind = socket.SOCK_DGRAM if small else socket.SOCK_STREAM
chunk = b"x" if small else b"x" * 65536
unit = 256 if small else 1  # kernel bytes held for each byte sent

pid = os.fork()
if pid == 0:
    pairs, total = [], 0
    try:
        while total < limit:
            a, b = socket.socketpair(socket.AF_UNIX, kind)
            a.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, BUF)
            b.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, BUF)
            a.setblocking(False)
            pairs.append((a, b))
            try:
                while total < limit:
                    total += a.send(chunk) * unit
            except BlockingIOError:
                pass
            except OSError as e:
                if e.errno != 55 or len(pairs) > 9000:  # ENOBUFS: this socket is full
                    raise
    except OSError as e:
        print("fill stopped: %s" % e, flush=True)
    print("holding %d MB in %d socket pairs" % (total >> 20, len(pairs)), flush=True)
    time.sleep(hold + 60)
    os._exit(0)

time.sleep(hold)
os.kill(pid, signal.SIGKILL)
os.waitpid(pid, 0)
print("released", flush=True)
