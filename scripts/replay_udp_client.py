#!/usr/bin/env python3
"""按 UNI 分析脚本导出的时间和大小分布回放 UDP 报文。"""

import argparse
import csv
import socket
import time


def load_port_mapping(schedule_path, preserve_ports, base_port):
    """根据 schedule 构造稳定的原始端口到回放端口映射。"""
    ports = []
    seen = set()
    with open(schedule_path, newline="") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            port = int(row["dst_port"])
            if port not in seen:
                seen.add(port)
                ports.append(port)
    ports.sort()
    if preserve_ports:
        return {port: port for port in ports}
    return {port: base_port + idx for idx, port in enumerate(ports)}


def main():
    parser = argparse.ArgumentParser(description="Replay a UDP packet schedule exported from the UNI trace analysis.")
    parser.add_argument("--schedule", required=True, help="Path to selected_dst_udp_schedule.csv.")
    parser.add_argument("--server-ip", required=True, help="Destination server IP.")
    parser.add_argument("--base-port", type=int, default=20000, help="Base port for remapping schedule ports.")
    parser.add_argument("--preserve-ports", action="store_true", help="Send to original dst_port values from the trace.")
    parser.add_argument("--speedup", type=float, default=1.0, help="Replay speedup factor. 2.0 means twice as fast.")
    parser.add_argument("--limit", type=int, default=0, help="Optional packet limit; 0 means replay all packets.")
    args = parser.parse_args()

    if args.speedup <= 0.0:
        raise SystemExit("--speedup must be positive")

    mapping = load_port_mapping(args.schedule, args.preserve_ports, args.base_port)
    print(f"loaded {len(mapping)} port mappings")
    for original, replay in list(mapping.items())[:20]:
        print(f"port map {original} -> {replay}")

    # 按长度复用 payload，避免大 schedule 持续重复分配字节串。
    payload_cache = {0: b""}
    sent_packets = 0
    sent_bytes = 0
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    start = time.monotonic()

    with open(args.schedule, newline="") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            if args.limit and sent_packets >= args.limit:
                break
            rel_ts = float(row["rel_ts_s"])
            payload_len = int(row["payload_len_bytes"])
            dst_port = mapping[int(row["dst_port"])]
            target = start + (rel_ts / args.speedup)
            while True:
                now = time.monotonic()
                remaining = target - now
                if remaining <= 0.0:
                    break
                # 用较短的 sleep 片段逼近目标时间，避免忙等。
                time.sleep(min(remaining, 0.001))

            payload = payload_cache.get(payload_len)
            if payload is None:
                payload = bytes(payload_len)
                payload_cache[payload_len] = payload
            sent = sock.sendto(payload, (args.server_ip, dst_port))
            sent_packets += 1
            sent_bytes += sent

    elapsed = time.monotonic() - start
    print(f"sent_packets={sent_packets}")
    print(f"sent_udp_payload_bytes={sent_bytes}")
    print(f"elapsed_s={elapsed:.6f}")
    if elapsed > 0.0:
        print(f"payload_mbps={sent_bytes * 8.0 / elapsed / 1_000_000.0:.6f}")


if __name__ == "__main__":
    main()
