"""采集本机回声交换，或在 lo 上限时观察指定端口的 TCP/UDP 首部。"""

import argparse
from collections import Counter
from contextlib import contextmanager, ExitStack
from pathlib import Path
import socket
import struct
import sys
import time


HOST = "127.0.0.1"
HOST_BYTES = socket.inet_aton(HOST)
ETH_P_IP = 0x0800
TCP_MESSAGE = b"tcp echo: hello\n"
UDP_MESSAGES = (b"ping", b"second datagram")


def local_socket(stack, kind):
    sock = stack.enter_context(socket.socket(socket.AF_INET, kind))
    sock.settimeout(3)
    sock.bind((HOST, 0))
    return sock


def read_exact(sock, size):
    data = bytearray()
    while len(data) < size:
        part = sock.recv(size - len(data))
        if not part:
            raise OSError("TCP 连接提前关闭")
        data.extend(part)
    return bytes(data)


def tcp_echo(client, listener):
    client.connect(listener.getsockname())
    peer, _ = listener.accept()
    with peer:
        peer.settimeout(3)
        client.sendall(TCP_MESSAGE)
        peer.sendall(read_exact(peer, len(TCP_MESSAGE)))
        if read_exact(client, len(TCP_MESSAGE)) != TCP_MESSAGE:
            raise OSError("TCP 回声内容有误")
        client.shutdown(socket.SHUT_WR)
        if peer.recv(1):
            raise OSError("TCP 请求尾部有多余数据")
        peer.shutdown(socket.SHUT_WR)
        if client.recv(1):
            raise OSError("TCP 响应尾部有多余数据")


def udp_echo(client, server):
    # 两端只接收对方这个端口的报文。
    client.connect(server.getsockname())
    server.connect(client.getsockname())
    for message in UDP_MESSAGES:
        client.send(message)
        server.send(server.recv(1024))
        if client.recv(1024) != message:
            raise OSError("UDP 回声内容有误")


def transport_header(frame):
    if len(frame) < 38 or frame[12:14] != b"\x08\x00" or frame[14] >> 4 != 4:
        return None
    if frame[26:30] != HOST_BYTES or frame[30:34] != HOST_BYTES:
        return None
    # 分片和保留标志位都不能用于确定完整的传输层首部。
    if int.from_bytes(frame[20:22], "big") & 0xbfff:
        return None
    ip_header = (frame[14] & 15) * 4
    ip_total = int.from_bytes(frame[16:18], "big")
    if ip_header < 20 or ip_total > len(frame) - 14:
        return None
    offset = 14 + ip_header
    transport_size = ip_total - ip_header
    proto = frame[23]
    if proto == socket.IPPROTO_TCP and transport_size >= 20:
        header_size = (frame[offset + 12] >> 4) * 4
        if not 20 <= header_size <= transport_size:
            return None
    elif proto == socket.IPPROTO_UDP and transport_size >= 8:
        udp_size = int.from_bytes(frame[offset + 4:offset + 6], "big")
        if not 8 <= udp_size <= transport_size:
            return None
        header_size = 8
    else:
        return None
    src, dst = struct.unpack_from("!HH", frame, offset)
    return (proto, src, dst), offset + header_size


def timestamp_us(control, stamp_option):
    # Linux 的 timespec 在不同字长上可能占 8 或 16 字节。
    for level, kind, raw in control:
        if level == socket.SOL_SOCKET and kind == stamp_option:
            if len(raw) == 16:
                sec, nsec = struct.unpack("=qq", raw)
            elif len(raw) == 8:
                sec, nsec = struct.unpack("=ii", raw)
            else:
                continue
            return sec, nsec // 1000
    raise OSError("收包时未取得内核时间戳")


def loopback_monitor(stack):
    if not sys.platform.startswith("linux"):
        raise OSError("实时采集需要 Linux 或 WSL2")
    # 协议号为 0 时套接字尚未收包，bind 后才开始接收 lo 的 IPv4 帧。
    monitor = stack.enter_context(socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0))
    stamp_option = getattr(socket, "SO_TIMESTAMPNS", 35)
    monitor.setsockopt(socket.SOL_SOCKET, stamp_option, 1)
    monitor.bind(("lo", ETH_P_IP))
    return monitor, stamp_option


def read_packet(monitor, stamp_option):
    frame, control, flags, address = monitor.recvmsg(65535 + 14, socket.CMSG_SPACE(16))
    if address[2] == socket.PACKET_OUTGOING or flags & socket.MSG_TRUNC:
        return None
    header = transport_header(frame)
    if header is None:
        return None
    if flags & socket.MSG_CTRUNC:
        raise OSError("时间戳缓冲区发生截断")
    sec, usec = timestamp_us(control, stamp_option)
    key, header_end = header
    return sec, usec, key, header_end, frame


def collect(monitor, allowed, stamp_option):
    records = []
    counts = Counter()
    monitor.settimeout(0.25)
    deadline = time.monotonic() + 2
    while time.monotonic() < deadline:
        try:
            packet = read_packet(monitor, stamp_option)
        except socket.timeout:
            break
        if packet is None:
            continue
        sec, usec, key, _, frame = packet
        if key not in allowed:
            continue
        counts[key] += 1
        records.append((sec, usec, frame))
    return records, counts


def capture():
    with ExitStack() as stack:
        pairs = {}
        for protocol, kind in ((socket.IPPROTO_TCP, socket.SOCK_STREAM),
                               (socket.IPPROTO_UDP, socket.SOCK_DGRAM)):
            pairs[protocol] = local_socket(stack, kind), local_socket(stack, kind)
        tcp_client, listener = pairs[socket.IPPROTO_TCP]
        udp_client, server = pairs[socket.IPPROTO_UDP]
        listener.listen(1)

        ports = {proto: (client.getsockname()[1], srv.getsockname()[1])
                 for proto, (client, srv) in pairs.items()}
        allowed = set()
        for proto, (client_port, server_port) in ports.items():
            allowed.update(((proto, client_port, server_port), (proto, server_port, client_port)))

        monitor, stamp_option = loopback_monitor(stack)
        tcp_echo(tcp_client, listener)
        udp_echo(udp_client, server)
        records, counts = collect(monitor, allowed, stamp_option)
        for key in allowed:
            required = len(UDP_MESSAGES) if key[0] == socket.IPPROTO_UDP else 1
            if counts[key] < required:
                raise OSError("缺少回声会话的收发记录")
        return records, counts, ports


@contextmanager
def open_pcap(path):
    output = path.open("xb")
    try:
        with output:
            output.write(struct.pack("<IHHiiII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
            yield output
    except BaseException:
        path.unlink()
        raise


def write_record(output, sec, usec, saved, wirelen):
    output.write(struct.pack("<IIII", sec, usec, len(saved), wirelen))
    output.write(saved)


def watch_port(output, port, seconds):
    count = 0
    with ExitStack() as stack:
        monitor, stamp_option = loopback_monitor(stack)
        print(f"监听 lo  127.0.0.1  端口 {port}  {seconds} 秒（只保存首部）", flush=True)
        deadline = time.monotonic() + seconds
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            monitor.settimeout(remaining)
            try:
                packet = read_packet(monitor, stamp_option)
            except socket.timeout:
                break
            if packet is None:
                continue
            sec, usec, (proto, src, dst), header_end, frame = packet
            if src != port and dst != port:
                continue
            write_record(output, sec, usec, frame[:header_end], len(frame))
            count += 1
            clock = time.strftime("%H:%M:%S", time.localtime(sec))
            label = "TCP" if proto == socket.IPPROTO_TCP else "UDP"
            print(f"{clock}.{usec:06d}  {label}  {src} -> {dst}  "
                  f"原长 {len(frame)} B  保存 {header_end} B", flush=True)
    return count


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path, help="新建的 .pcap 文件")
    parser.add_argument("--watch-port", type=int, metavar="PORT", help="被动监听的本机端口")
    parser.add_argument("--seconds", type=int, metavar="N", help="监听 1 至 300 秒，默认 10 秒")
    args = parser.parse_args()
    if args.watch_port is not None and not 1 <= args.watch_port <= 65535:
        parser.error("端口应在 1 至 65535 之间")
    if args.seconds is not None and (args.watch_port is None or not 1 <= args.seconds <= 300):
        parser.error("--seconds 需配合 --watch-port 使用，范围为 1 至 300")
    target = args.file
    try:
        with open_pcap(target) as output:
            if args.watch_port is None:
                records, counts, ports = capture()
                for sec, usec, frame in records:
                    write_record(output, sec, usec, frame, len(frame))
                total = len(records)
                print("lo  •  127.0.0.1  •  IPv4")
                for proto, label in ((socket.IPPROTO_TCP, "TCP"), (socket.IPPROTO_UDP, "UDP")):
                    a, b = ports[proto]
                    print(f"{label}  {a} -> {b}  {counts[proto, a, b]} 帧；"
                          f"{b} -> {a}  {counts[proto, b, a]} 帧")
            else:
                total = watch_port(output, args.watch_port, args.seconds or 10)
    except FileExistsError:
        parser.exit(1, "同名文件已经存在，请更换输出文件名。\n")
    except PermissionError as exc:
        parser.exit(1, f"权限不足（Linux 原始套接字需要 CAP_NET_RAW，输出目录需可写）: {exc}\n")
    except (OSError, ValueError) as exc:
        parser.exit(1, f"采集失败: {exc}\n")
    print(f"已写入 {target.name}，共 {total} 帧。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
