"""按协议和端口查看 PCAP，或把匹配的记录写为 CSV。"""

import argparse
import csv
import os
import sys
import tempfile
from collections import Counter
from pathlib import Path

from packets import decode_frame, iter_pcap, matches


def port_number(text):
    value = int(text)
    if not 0 <= value <= 65535:
        raise argparse.ArgumentTypeError("端口应在 0 到 65535 之间")
    return value


def endpoint(address, port):
    return (address or "-") if port is None else f"{address}:{port}"


def inspect(path, proto, port, writer):
    total = shown = 0
    start = None
    counts = Counter()
    if writer:
        writer.writerow(("no", "relative_s", "protocol", "source", "destination",
                         "source_port", "destination_port", "captured_bytes",
                         "wire_bytes", "summary"))
    print("   No.     Time (s)  Proto  Source                  Destination             Cap/Wire  Info")
    for total, (timestamp, frame, wire) in enumerate(iter_pcap(path), 1):
        if start is None:
            start = timestamp
        row = decode_frame(frame)
        if not matches(row, proto, port):
            continue
        shown += 1
        counts[row["proto"]] += 1
        relative = f"{timestamp - start:.6f}"
        source = endpoint(row["src"], row["sport"])
        destination = endpoint(row["dst"], row["dport"])
        size = f"{len(frame)}/{wire}"
        print(f"{total:6}  {relative:>11}  {row['proto']:<5}  {source:<22}  "
              f"{destination:<22}  {size:>8}  {row['info']}")
        if writer:
            writer.writerow((total, relative, row["proto"], row["src"], row["dst"],
                             row["sport"], row["dport"], len(frame), wire, row["info"]))
    print(f"共 {total} 帧，匹配 {shown} 帧")
    if counts:
        print("  ".join(f"{name}={counts[name]}" for name in sorted(counts)))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path, help="经典 PCAP 文件")
    parser.add_argument("--proto", type=str.upper,
                        choices=("ETH", "ARP", "IPV4", "ICMP", "TCP", "UDP"))
    parser.add_argument("--port", type=port_number, help="匹配源端口或目的端口")
    parser.add_argument("--csv", type=Path, help="保存筛选结果")
    args = parser.parse_args(argv)
    temporary = None
    try:
        if args.csv is None:
            inspect(args.file, args.proto, args.port, None)
        else:
            if args.csv.exists() and args.csv.samefile(args.file):
                raise ValueError("CSV 输出路径与输入文件相同")
            with tempfile.NamedTemporaryFile("w", dir=args.csv.parent, delete=False,
                                             encoding="utf-8-sig", newline="") as dest:
                temporary = dest.name
                inspect(args.file, args.proto, args.port, csv.writer(dest))
            os.replace(temporary, args.csv)
            temporary = None
            print(f"已写入 {args.csv}")
    except (OSError, ValueError) as exc:
        print(f"读取或导出失败：{exc}", file=sys.stderr)
        return 1
    finally:
        if temporary is not None:
            Path(temporary).unlink(missing_ok=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
