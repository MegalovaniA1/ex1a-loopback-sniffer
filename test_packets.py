import csv
import io
import socket
import struct
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from inspect_pcap import main
from packets import decode_frame, iter_pcap, matches


MACS = bytes.fromhex("020000000002020000000001")
IPS = socket.inet_aton("192.0.2.1") + socket.inet_aton("192.0.2.2")


def ethernet(payload, kind=0x0800):
    return MACS + struct.pack("!H", kind) + payload


def ipv4(proto, payload, *, options=b"", fragment=0):
    ihl = 20 + len(options)
    return struct.pack("!BBHHHBBH", 0x40 | ihl // 4, 0, ihl + len(payload),
                       7, fragment, 64, proto, 0) + IPS + options + payload


def udp(data):
    return struct.pack("!HHHH", 40000, 9000, 8 + len(data), 0) + data


def pcap(frames, *, endian="<", nanos=False, linktype=1):
    magic = 0xa1b23c4d if nanos else 0xa1b2c3d4
    header = struct.pack(endian + "IHHIIII", magic, 2, 4, 0, 0, 65535, linktype)
    chunks = [header]
    for i, frame in enumerate(frames):
        chunks += [struct.pack(endian + "IIII", 100 + i, 500, len(frame), len(frame)), frame]
    return b"".join(chunks)


class FrameTests(unittest.TestCase):
    def test_udp_vlan_options_padding(self):
        ip = ipv4(17, udp(b"hello"), options=b"\x01\x01\x00\x00")
        frame = ethernet(struct.pack("!HH", 123, 0x0800) + ip + b"padding", 0x8100)
        row = decode_frame(frame)
        self.assertEqual((row["src"], row["dst"]), ("192.0.2.1", "192.0.2.2"))
        self.assertEqual((row["proto"], row["sport"], row["dport"]), ("UDP", 40000, 9000))
        self.assertEqual(row["info"], "data=5 B")
        self.assertTrue(matches(row, "udp", 9000))
        self.assertTrue(matches(row, port=40000))
        self.assertFalse(matches(row, "TCP", 9000))

    def test_tcp_syn_and_offset(self):
        tcp = struct.pack("!HHIIBBHHH", 49152, 80, 42, 0, 0x50, 0x02, 2048, 0, 0)
        row = decode_frame(ethernet(ipv4(6, tcp)))
        self.assertEqual(row["info"], "[SYN] seq=42 ack=0 data=0 B")
        invalid = tcp[:12] + b"\x40" + tcp[13:]
        self.assertIsNone(decode_frame(ethernet(ipv4(6, invalid)))["sport"])

    def test_echo_and_arp(self):
        echo = struct.pack("!BBHHH", 8, 0, 0, 123, 7)
        self.assertIn("Echo request id=123 seq=7", decode_frame(ethernet(ipv4(1, echo)))["info"])
        arp = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1)
        arp += MACS[6:12] + IPS[:4] + bytes(6) + IPS[4:]
        row = decode_frame(ethernet(arp, 0x0806))
        self.assertEqual((row["proto"], row["dst"]), ("ARP", "192.0.2.2"))
        self.assertIn("查询", row["info"])

    def test_fragment_cannot_create_ports(self):
        datagram = udp(b"abcdefghijklmnopqrstuvwxyz")
        first = decode_frame(ethernet(ipv4(17, datagram[:16], fragment=0x2000)))
        self.assertEqual(first["dport"], 9000)
        last = decode_frame(ethernet(ipv4(17, datagram[16:], fragment=2)))
        self.assertEqual(last["proto"], "IPV4")
        self.assertIsNone(last["sport"])
        self.assertIn("16 B", last["info"])

    def test_short_frames_and_bad_lengths(self):
        frame = ethernet(ipv4(17, udp(b"demo")))
        for length in range(len(frame) + 1):
            row = decode_frame(frame[:length])
            self.assertEqual(set(row), {"src", "dst", "proto", "sport", "dport", "info"})
            if length < 14 + 20 + 8:
                self.assertIsNone(row["sport"])
        self.assertIn("缺 2 B", decode_frame(frame[:-2])["info"])
        invalid_udp = struct.pack("!HHHH", 80, 53, 90, 0)
        self.assertIn("无效", decode_frame(ethernet(ipv4(17, invalid_udp)))["info"])
        self.assertIn("VLAN", decode_frame(ethernet(b"\x01", 0x88a8))["info"])


class ReaderTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "lab.pcap"
        self.frame = ethernet(ipv4(17, udp(b"hello")))

    def test_byte_order_and_precision(self):
        for endian in ("<", ">"):
            for nanos in (True, False):
                self.path.write_bytes(pcap([self.frame], endian=endian, nanos=nanos))
                (timestamp, frame, wire), = iter_pcap(self.path)
                self.assertEqual((frame, wire), (self.frame, len(self.frame)))
                self.assertAlmostEqual(timestamp, 100 + (0.0000005 if nanos else 0.0005), places=9)

    def test_short_snapshot(self):
        prefix = pcap([]) + struct.pack("<IIII", 101, 0, 18, len(self.frame))
        self.path.write_bytes(prefix + self.frame[:18])
        (_, frame, wire), = iter_pcap(self.path)
        self.assertEqual((len(frame), wire), (18, len(self.frame)))

    def test_broken_container(self):
        complete = pcap([self.frame])
        for data in (b"", pcap([], linktype=101), complete[:-1], complete[:26],
                     pcap([]) + struct.pack("<IIII", 100, 0, 100, 30)):
            self.path.write_bytes(data)
            with self.assertRaises(ValueError):
                list(iter_pcap(self.path))

    def test_csv_and_failed_export(self):
        self.path.write_bytes(pcap([self.frame, ethernet(bytes(20), 0x88b5)]))
        out = self.path.with_suffix(".csv")
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main([str(self.path), "--port", "9000", "--csv", str(out)]), 0)
        with out.open(encoding="utf-8-sig", newline="") as handle:
            rows = list(csv.DictReader(handle))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["destination_port"], "9000")
        self.assertEqual(rows[0]["relative_s"], "0.000000")
        good = out.read_bytes()
        self.path.write_bytes(pcap([self.frame]) + b"x")
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(main([str(self.path), "--csv", str(out)]), 1)
            self.assertEqual(main([str(self.path), "--csv", str(self.path)]), 1)
        self.assertEqual(out.read_bytes(), good)


if __name__ == "__main__":
    unittest.main()
