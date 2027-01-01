"""The tunnel's TCP against smoltcp, an independent TCP/IPv6 implementation
playing the device (tests/peers/smolpeer: it listens on port 5000 and echoes
everything back): a large transfer arrives intact both ways. Build it with
`cargo build --release` in tests/peers/smolpeer and set SMOLPEER to the
binary; without it these skip. Also the checksum and the packet splitter."""

import os
import queue
import socket
import struct
import sys
import subprocess
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import helpers  # noqa: E402,F401  (a scratch home)

from sibootx.device import tcp

SMOLPEER = os.environ.get("SMOLPEER")


class Pieces(unittest.TestCase):
    def test_checksum(self):
        whole = bytes([0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde])
        self.assertEqual(tcp.checksum(whole), 0x1e96)
        self.assertEqual(tcp.checksum(bytes([0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7])), 0x220d)

    def test_reassembler(self):
        p1 = bytes([0x60, 0, 0, 0, 0, 2, 6, 64]) + bytes(32) + bytes([1, 2])
        r = tcp.Reassembler()
        self.assertEqual(len(r.push(p1 + p1[:10])), 1)
        self.assertEqual(len(r.push(p1[10:])), 1)

    def test_options(self):
        opts = bytes([1, 2, 4, 0x1f, 0x40, 1, 3, 3, 7, 0])
        self.assertEqual(tcp.tcp_option(opts, 2), b"\x1f\x40")
        self.assertEqual(tcp.tcp_option(opts, 3), b"\x07")
        self.assertIsNone(tcp.tcp_option(opts, 8))


    def test_an_idle_stack_does_not_tick(self):
        """The ticker sleeps while no connection is open, and wakes for one."""
        import time
        stack = tcp.Stack(bytes(16), bytes(15) + b"\1", 1500, lambda p: None)
        ticks = []
        real = stack._tick
        stack._tick = lambda: (ticks.append(1), real())
        time.sleep(0.3)
        self.assertEqual(ticks, [])
        try:
            stack.connect(5000, timeout=0.3)
        except tcp.TcpError:
            pass
        self.assertTrue(ticks, "no tick while a connection was being made")
        stack.link_down("test over")


class Segments(unittest.TestCase):
    """The stack against segments made by hand, as iOS's own TCP sends them."""

    def setUp(self):
        self.ours, self.theirs = (socket.inet_pton(socket.AF_INET6, a) for a in ("fd00::2", "fd00::1"))
        self.sent = []
        self.stack = tcp.Stack(self.ours, self.theirs, 16000, self.sent.append)
        out = {}
        t = threading.Thread(target=lambda: out.update(conn=self.stack.connect(5000)))
        t.start()
        while not self.sent:
            time.sleep(0.01)
        self.port, _, iss = struct.unpack_from(">HHI", self.sent[0], 40)
        self.ack = (iss + 1) & 0xFFFFFFFF
        self.deliver(tcp.SYN | tcp.ACK, 999)
        t.join(5)
        self.conn = out["conn"]
        self.sent.clear()

    def tearDown(self):
        self.stack.link_down("test over")

    def deliver(self, flags, seq, payload=b""):
        t = struct.pack(">HHIIBBHHH", 5000, self.port, seq, self.ack, 5 << 4, flags, 65535, 0, 0) + payload
        self.stack.deliver(struct.pack(">IHBB", 0x60000000, len(t), 6, 64) + self.theirs + self.ours + t)

    def acks(self):
        """The acknowledgment number of every segment sent since the last ask."""
        out = [struct.unpack_from(">I", p, 48)[0] for p in self.sent]
        self.sent.clear()
        return out

    def test_a_keepalive_probe_is_answered(self):
        """iOS asks an idle connection whether it is still there with an empty segment one below the next byte, and
        resets it when nothing comes back: an install iOS said nothing about for 31 s failed (issues 87 and 94)."""
        self.deliver(tcp.ACK, 999)
        self.assertEqual(self.acks(), [1000])
        self.deliver(tcp.ACK | tcp.PSH, 1000, b"hello")
        self.assertEqual(self.acks(), [1005])
        self.deliver(tcp.ACK, 1004)
        self.assertEqual(self.acks(), [1005])
        self.assertEqual(self.conn.read_exact(5), b"hello")

    def test_a_plain_acknowledgment_is_not(self):
        self.deliver(tcp.ACK, 1000)
        self.assertEqual(self.acks(), [], "two stacks would answer each other for ever")

    def test_a_repeated_syn_ack_or_fin_is_answered(self):
        """Our answer to it was lost: without another one the device sends it again until it gives up."""
        self.deliver(tcp.SYN | tcp.ACK, 999)
        self.assertEqual(self.acks(), [1000])
        for _ in range(2):
            self.deliver(tcp.FIN | tcp.ACK, 1000)
            self.assertEqual(self.acks(), [1001])


class SmallQueue:
    """An iPhone whose tunnel drops what doesn't fit its queue of `cap` packets, and answers each `piece` bytes.
    `mute`: after that many bytes it stays open and says nothing, as an iOS 27 tunnel does.
    `shut`: after that many bytes it takes nothing more, and the word that it does again is lost."""

    def __init__(self, cap, piece, shut=None, mute=None):
        self.ours, self.theirs = (socket.inet_pton(socket.AF_INET6, a) for a in ("fd00::2", "fd00::1"))
        self.cap, self.piece, self.shut, self.mute = cap, piece, shut, mute
        self.queue, self.dropped, self.got = queue.Queue(), 0, bytearray()
        self.stack = tcp.Stack(self.ours, self.theirs, 16000, self.take)
        threading.Thread(target=self.run, daemon=True).start()

    def take(self, packet):
        if self.queue.qsize() >= self.cap:
            self.dropped += 1
        else:
            self.queue.put(packet)

    def run(self):
        seq, answered, kept = 999, 0, {}
        while True:
            p = self.queue.get()
            if p is None:
                return
            time.sleep(len(p) / 60e6)
            port, _, s, _, off, flags = struct.unpack_from(">HHIIBB", p, 40)
            data, window, options = p[40 + (off >> 4) * 4:], 65535, b""

            def out(flags, more=b""):
                t = struct.pack(">HHIIBBHHH", 5000, port, seq, rcv, (20 + len(options)) // 4 << 4, flags, window, 0,
                                0) + options + more
                self.stack.deliver(struct.pack(">IHBB", 0x60000000, len(t), 6, 64) + self.theirs + self.ours + t)
            if flags & tcp.SYN:
                rcv, options = (s + 1) & 0xFFFFFFFF, bytes([2, 4, 0x1f, 0xff, 1, 3, 3, 6])
                out(tcp.SYN | tcp.ACK)
                seq += 1
                continue
            if not data or self.mute and len(self.got) >= self.mute:
                continue
            if self.shut and len(self.got) >= self.shut and len(data) == 1:
                self.shut = None        # asked again: it takes more
            kept[s] = data
            while rcv in kept:
                d = kept.pop(rcv)
                self.got += d
                rcv = (rcv + len(d)) & 0xFFFFFFFF
            if self.shut and len(self.got) >= self.shut:
                window = 0
            out(tcp.ACK)
            while len(self.got) - answered >= self.piece:
                answered += self.piece
                out(tcp.ACK | tcp.PSH, b"ok")
                seq += 2


class OnePacketAWrite(unittest.TestCase):
    def test_packets_are_never_joined(self):
        """As idevice sends them: joined, iOS 27's tunnel stopped at the end of a megabyte."""
        from sibootx.device import session
        t = session.Tunnel.__new__(session.Tunnel)
        t.outgoing, t.closed, wrote = queue.Queue(), False, []
        packets = [bytes([i]) * n for i, n in enumerate((60, 8192, 8192, 7788, 100))]
        for p in packets + [None]:
            t.outgoing.put(p)
        t._write(mock.Mock(write=wrote.append))
        self.assertEqual(wrote, packets)

    def test_the_log_says_which_side_stopped(self):
        from sibootx.device import session
        t = session.Tunnel.__new__(session.Tunnel)
        t.writing, t.came = 0, time.monotonic() - 12
        t.sock = mock.Mock(getsockopt=lambda level, option: {0x1020: 7, 0x1024: 32364}[option])
        with mock.patch.object(session.sys, "platform", "ios"):
            self.assertEqual(t._sending(), ", everything was sent, its last bytes 12 s ago; iOS hasn't taken 32364 bytes, "
                                           "siboot X hasn't read 7")


class Losses(unittest.TestCase):
    """An upload to an iPhone that drops what doesn't fit: iOS 27 dropped half of each megabyte, and each lost segment
    took 0.4 s to go again, so a write wasn't answered in the minute it has."""

    def upload(self, pieces, **peer):
        phone = SmallQueue(piece=1 << 20, **peer)
        data = bytes(i * 7 % 251 for i in range(1 << 20))
        try:
            conn = phone.stack.connect(5000)
            started = time.monotonic()
            for _ in range(pieces):
                conn.write_all(data)
                self.assertEqual(conn.read_exact(2, timeout=15), b"ok")
            took = time.monotonic() - started
        finally:
            phone.stack.link_down("test over")
            phone.queue.put(None)
        self.assertEqual(bytes(phone.got), data * pieces)
        return phone, conn, took

    def test_a_small_queue(self):
        for cap in (3, 5):
            phone, conn, took = self.upload(6, cap=cap)
            self.assertGreater(phone.dropped, 0)
            self.assertGreaterEqual(conn.resent, phone.dropped)
            self.assertLess(took, 6, "%d packets of room" % cap)

    def test_a_tunnel_that_falls_silent(self):
        """Given up soon, not after a minute, and the next one sends less, in the smallest packets."""
        self.addCleanup(setattr, tcp._Pace, "step", 0)
        with mock.patch.object(tcp, "SILENCE", 1):
            for window, packet in tcp.PACES + tcp.PACES[-1:]:
                phone = SmallQueue(1000, 1 << 20, mute=300000)
                self.assertEqual((phone.stack.window, phone.stack.max_mss), (window, packet - 60))
                conn, started = phone.stack.connect(5000), time.monotonic()
                with self.assertRaisesRegex(tcp.TcpError, tcp.FELL_SILENT):
                    conn.write_all(bytes(1 << 20))
                    conn.read_exact(2)
                self.assertLess(time.monotonic() - started, 8)
                with self.assertRaisesRegex(tcp.TcpError, tcp.FELL_SILENT):
                    phone.stack.connect(5000)
                phone.queue.put(None)

    def test_at_most_a_window_at_once(self):
        phone = SmallQueue(1000, 1 << 20)
        most = []
        real = phone.stack._pump
        phone.stack._pump = lambda c: (real(c), most.append(c.in_flight()))
        conn = phone.stack.connect(5000)
        for _ in range(3):
            conn.write_all(bytes(1 << 20))
            self.assertEqual(conn.read_exact(2), b"ok")
        phone.stack.link_down("test over")
        phone.queue.put(None)
        self.assertLessEqual(max(most), 64 << 10)

    def test_a_window_that_shut(self):
        self.assertLess(self.upload(2, cap=1000, shut=300000)[2], 4)

    def test_a_window_that_grows_is_no_loss(self):
        ours, theirs, sent = b"\1" * 16, b"\2" * 16, []
        stack = tcp.Stack(ours, theirs, 16000, sent.append)
        c = tcp._Conn(stack, 7000, 5000, 1)
        c.established, c.mss, c.peer_window, c.rcv_nxt = True, 1000, 3000, 5
        stack.conns[7000] = c
        c.retransmit_at = time.monotonic() + 60
        c.out.push(bytes(5000))
        c.snd_nxt = (c.snd_una + 3000) & 0xFFFFFFFF
        for window in (3001, 3002, 3003, 3004):
            stack.deliver(
                struct.pack(">IHBB", 0x60000000, 20, 6, 64) + theirs + ours +
                struct.pack(">HHIIBBHHH", 5000, 7000, 5, c.snd_una, 5 << 4, tcp.ACK, window, 0, 0))
        self.assertEqual((c.resent, c.recover), (0, None))
        stack.link_down("test over")


@unittest.skipUnless(SMOLPEER, "SMOLPEER (tests/peers/smolpeer) not built")
class AgainstSmoltcp(unittest.TestCase):
    def echo(self, mtu, buffer, total):
        peer = subprocess.Popen([SMOLPEER, str(mtu), str(buffer)], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        write_lock = threading.Lock()

        def send(packet):
            with write_lock:
                peer.stdin.write(struct.pack(">I", len(packet)) + packet)
                peer.stdin.flush()

        ours = socket.inet_pton(socket.AF_INET6, "fd00::2")
        theirs = socket.inet_pton(socket.AF_INET6, "fd00::1")
        stack = tcp.Stack(ours, theirs, 16000, send)

        def link():
            while True:
                head = peer.stdout.read(4)
                if len(head) < 4:
                    return
                stack.deliver(peer.stdout.read(struct.unpack(">I", head)[0]))

        threading.Thread(target=link, daemon=True).start()
        try:
            conn = stack.connect(5000)
            data = bytes((i * 7) % 251 for i in range(total))
            got = bytearray()

            def reader():
                while len(got) < total:
                    got.extend(conn.read_exact(min(65536, total - len(got)), timeout=30))

            t = threading.Thread(target=reader)
            t.start()
            for at in range(0, total, 16384):
                conn.write_all(data[at:at + 16384])
            t.join(60)
            self.assertEqual(len(got), total)
            self.assertTrue(bytes(got) == data, "echoed bytes differ")
            conn.close()
        finally:
            stack.link_down("test over")
            peer.kill()
            peer.wait()
            peer.stdin.close()
            peer.stdout.close()

    def test_echo(self):
        self.echo(1500, 65536, 300000)

    def test_big_segments_and_scaled_window(self):
        """Jumbo segments (the tunnel's MTU) and a peer window above 64 KiB,
        which only works when window scaling is honoured."""
        self.echo(9000, 1 << 20, 3000000)


if __name__ == "__main__":
    unittest.main()
