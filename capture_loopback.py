"""采集一次本机 TCP、UDP 回声交换，写入经典 PCAP 文件。"""

import argparse
from collections import Counter
from contextlib import ExitStack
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


def session_key(frame):
    if len(frame) < 38 or frame[12:14] != b"\x08\x00" or frame[14] >> 4 != 4:
        return None
    if frame[26:30] != HOST_BYTES or frame[30:34] != HOST_BYTES:
        return None
    if int.from_bytes(frame[20:22], "big") & 0x3fff:
        return None
    header_len = (frame[14] & 15) * 4
    if header_len < 20 or len(frame) < 14 + header_len + 4:
        return None
    src, dst = struct.unpack_from("!HH", frame, 14 + header_len)
    return frame[23], src, dst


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


def collect(monitor, allowed, stamp_option):
    records = []
    counts = Counter()
    monitor.settimeout(0.25)
    deadline = time.monotonic() + 2
    while time.monotonic() < deadline:
        try:
            frame, control, flags, address = monitor.recvmsg(65535, socket.CMSG_SPACE(16))
        except socket.timeout:
            break
        if address[2] == socket.PACKET_OUTGOING:
            continue
        key = session_key(frame)
        if key not in allowed:
            continue
        if flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
            raise OSError("采集缓冲区发生截断")
        counts[key] += 1
        records.append((*timestamp_us(control, stamp_option), frame))
    return records, counts


def capture():
    if not sys.platform.startswith("linux"):
        raise OSError("实时采集需要 Linux 或 WSL2")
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

        # 协议号为 0 时套接字尚未收包，bind 后才开始接收 lo 的 IPv4 帧。
        monitor = stack.enter_context(socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0))
        stamp_option = getattr(socket, "SO_TIMESTAMPNS", 35)
        monitor.setsockopt(socket.SOL_SOCKET, stamp_option, 1)
        monitor.bind(("lo", ETH_P_IP))
        tcp_echo(tcp_client, listener)
        udp_echo(udp_client, server)
        records, counts = collect(monitor, allowed, stamp_option)
        for key in allowed:
            required = len(UDP_MESSAGES) if key[0] == socket.IPPROTO_UDP else 1
            if counts[key] < required:
                raise OSError("缺少回声会话的收发记录")
        return records, counts, ports


def save_pcap(path, records):
    data = bytearray(struct.pack("<IHHiiII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
    for sec, usec, frame in records:
        data.extend(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
        data.extend(frame)
    with path.open("xb") as output:
        try:
            output.write(data)
            output.flush()
        except OSError:
            output.close()
            path.unlink()
            raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path, help="新建的 .pcap 文件")
    target = parser.parse_args().file
    try:
        records, counts, ports = capture()
        save_pcap(target, records)
    except FileExistsError:
        parser.exit(1, "同名文件已经存在，请更换输出文件名。\n")
    except PermissionError as exc:
        parser.exit(1, f"权限不足（Linux 原始套接字需要 CAP_NET_RAW，输出目录需可写）: {exc}\n")
    except (OSError, ValueError) as exc:
        parser.exit(1, f"采集失败: {exc}\n")
    print("lo  •  127.0.0.1  •  IPv4")
    for proto, label in ((socket.IPPROTO_TCP, "TCP"), (socket.IPPROTO_UDP, "UDP")):
        a, b = ports[proto]
        print(f"{label}  {a} -> {b}  {counts[proto, a, b]} 帧；"
              f"{b} -> {a}  {counts[proto, b, a]} 帧")
    print(f"已写入 {target.name}，共 {len(records)} 帧。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
