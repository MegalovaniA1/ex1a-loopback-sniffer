"""读取经典 PCAP 文件，解析以太网帧的首部。"""

import socket
import struct


_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
}
_VLAN = {0x8100, 0x88A8}
_TCP_FLAGS = (
    (0x01, "FIN"), (0x02, "SYN"), (0x04, "RST"), (0x08, "PSH"),
    (0x10, "ACK"), (0x20, "URG"), (0x40, "ECE"), (0x80, "CWR"),
)


def iter_pcap(path):
    """依次产生 (Unix 时间戳, 已捕获的帧字节, 原始帧长)。"""
    with open(path, "rb") as stream:
        header = stream.read(24)
        if len(header) != 24 or header[:4] not in _MAGIC:
            raise ValueError("文件头无效；请输入经典 PCAP 文件")
        endian, ticks_per_second = _MAGIC[header[:4]]
        major, minor, _, _, snaplen, linktype = struct.unpack(
            endian + "HHiIII", header[4:]
        )
        if (major, minor) != (2, 4):
            raise ValueError(f"不支持 PCAP 版本 {major}.{minor}")
        if linktype & 0xffff != 1:
            raise ValueError(f"不支持链路类型 {linktype & 0xffff}，需要 Ethernet")
        if snaplen == 0:
            raise ValueError("PCAP 快照长度为零")
        record = struct.Struct(endian + "IIII")
        number = 0
        while True:
            fields = stream.read(record.size)
            if not fields:
                return
            number += 1
            if len(fields) != record.size:
                raise ValueError(f"第 {number} 条记录的记录头不完整")
            sec, frac, captured, original = record.unpack(fields)
            if frac >= ticks_per_second or captured > min(snaplen, original):
                raise ValueError(f"第 {number} 条记录的时间或长度字段无效")
            # 在按声明长度分配内存前拦住损坏的长度字段。
            if captured > 16 * 1024 * 1024:
                raise ValueError(f"第 {number} 条记录超过 16 MiB 单帧读取上限")
            frame = stream.read(captured)
            if len(frame) != captured:
                raise ValueError(f"第 {number} 条记录缺少 {captured - len(frame)} 字节")
            yield sec + frac / ticks_per_second, frame, original


def _arp(payload, row):
    row["proto"] = "ARP"
    if len(payload) < 8:
        return "ARP 首部截短"
    htype, ptype, hlen, plen, op = struct.unpack_from("!HHBBH", payload)
    if (htype, ptype, hlen, plen) != (1, 0x0800, 6, 4):
        return f"操作码 {op}，地址长度 {hlen}/{plen}"
    if len(payload) < 28:
        return "ARP 地址字段截短"
    row["src"] = socket.inet_ntoa(payload[14:18])
    row["dst"] = socket.inet_ntoa(payload[24:28])
    if op == 1:
        return f"查询 {row['dst']} 的 MAC 地址"
    if op == 2:
        return f"{row['src']} 的 MAC 地址为 {payload[8:14].hex(':')}"
    return f"操作码 {op}"


def _tcp(payload, expected, row):
    if len(payload) < 20:
        return "TCP 首部截短"
    offset = (payload[12] >> 4) * 4
    if offset < 20 or offset > expected:
        return "TCP 首部长度无效"
    if offset > len(payload):
        return "TCP 选项截短"
    row["sport"], row["dport"], seq, ack = struct.unpack_from("!HHII", payload)
    flags = ",".join(name for bit, name in _TCP_FLAGS if payload[13] & bit)
    return f"[{flags or '-'}] seq={seq} ack={ack} data={expected - offset} B"


def _udp(payload, expected, more_fragments, row):
    if len(payload) < 8:
        return "UDP 首部截短"
    sport, dport, length = struct.unpack_from("!HHH", payload)
    if length < 8 or (length > expected and not more_fragments):
        return f"UDP 长度无效 ({length})"
    row["sport"], row["dport"] = sport, dport
    return f"data={length - 8} B"


def _icmp(payload):
    if len(payload) < 4:
        return "ICMP 首部截短"
    typ, code = payload[:2]
    if typ in (0, 8) and code == 0:
        if len(payload) < 8:
            return "ICMP Echo 首部截短"
        ident, seq = struct.unpack_from("!HH", payload, 4)
        kind = "reply" if typ == 0 else "request"
        return f"Echo {kind} id={ident} seq={seq}"
    return f"type={typ} code={code}"


def _ipv4(packet, row):
    row["proto"] = "IPV4"
    if len(packet) < 20:
        return "IPv4 首部截短"
    ihl = (packet[0] & 0x0f) * 4
    total = struct.unpack_from("!H", packet, 2)[0]
    if packet[0] >> 4 != 4 or ihl < 20 or ihl > total:
        return "IPv4 版本或长度字段无效"
    row["src"] = socket.inet_ntoa(packet[12:16])
    row["dst"] = socket.inet_ntoa(packet[16:20])
    if ihl > len(packet):
        return "IPv4 选项截短"
    frag = struct.unpack_from("!H", packet, 6)[0]
    proto = packet[9]
    if frag & 0x1fff:
        return f"IPv4 后续分片，偏移 {(frag & 0x1fff) * 8} B，协议号 {proto}"
    more_fragments = bool(frag & 0x2000)
    payload = packet[ihl:total]  # 忽略链路层填充，只读取 IP 总长度以内的字节。
    row["proto"] = {1: "ICMP", 6: "TCP", 17: "UDP"}.get(proto, "IPV4")
    if proto == 6:
        info = _tcp(payload, total - ihl, row)
    elif proto == 17:
        info = _udp(payload, total - ihl, more_fragments, row)
    elif proto == 1:
        info = _icmp(payload)
    else:
        info = f"协议号 {proto}"
    if more_fragments:
        info += "；首个分片"
    if total > len(packet):
        info += f"；缺 {total - len(packet)} B"
    return info


def decode_frame(frame):
    """提取可核实的首部字段；未读到的地址留空，端口用 None 表示。"""
    row = dict(proto="ETH", src="", dst="", sport=None, dport=None, info="")
    if len(frame) < 14:
        row["info"] = "Ethernet 首部截短"
        return row
    row["src"], row["dst"] = frame[6:12].hex(":"), frame[:6].hex(":")
    ethertype = struct.unpack_from("!H", frame, 12)[0]
    start = 14
    while ethertype in _VLAN:
        if start + 4 > len(frame):
            row["info"] = "VLAN 标签截短"
            return row
        ethertype = struct.unpack_from("!H", frame, start + 2)[0]
        start += 4
    if ethertype == 0x0800:
        row["src"] = row["dst"] = ""
        row["info"] = _ipv4(frame[start:], row)
    elif ethertype == 0x0806:
        row["src"] = row["dst"] = ""
        row["info"] = _arp(frame[start:], row)
    else:
        row["info"] = f"EtherType 0x{ethertype:04x}"
    return row


def matches(row, proto=None, port=None):
    return (not proto or row["proto"] == proto.upper()) and (
        port is None or port in (row["sport"], row["dport"])
    )
