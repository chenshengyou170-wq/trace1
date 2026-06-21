#!/usr/bin/env python3
"""在映射后的本地端口上接收导出的 UDP 回放流量。"""

import argparse
import csv
import selectors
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
    parser = argparse.ArgumentParser(description="UDP sink for replaying schedules exported from the UNI trace analysis.")
    parser.add_argument("--schedule", required=True, help="Path to selected_dst_udp_schedule.csv.")
    parser.add_argument("--bind-ip", default="0.0.0.0", help="Bind address.")
    parser.add_argument("--base-port", type=int, default=20000, help="Base port for remapping schedule ports.")
    parser.add_argument("--preserve-ports", action="store_true", help="Bind original schedule ports instead of remapping.")
    parser.add_argument("--report-interval", type=float, default=5.0, help="Periodic report interval in seconds.")
    args = parser.parse_args()

    mapping = load_port_mapping(args.schedule, args.preserve_ports, args.base_port)
    selector = selectors.DefaultSelector()
    sockets = []
    for original, replay in mapping.items():
        # 每个回放端口绑定一个 UDP socket，便于保留原始端口分布。
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind((args.bind_ip, replay))
        sock.setblocking(False)
        selector.register(sock, selectors.EVENT_READ, data=(original, replay))
        sockets.append(sock)

    print(f"listening on {len(sockets)} UDP ports")
    for original, replay in list(mapping.items())[:20]:
        print(f"port map {original} -> {replay}")

    packet_count = 0
    byte_count = 0
    last_report = time.monotonic()
    start = last_report
    per_port = {replay: [0, 0] for replay in mapping.values()}

    try:
        while True:
            events = selector.select(timeout=1.0)
            for key, _ in events:
                sock = key.fileobj
                replay_port = key.data[1]
                # 一次性把当前 socket 读空，避免热点端口拖慢其他端口。
                while True:
                    try:
                        payload, _addr = sock.recvfrom(65535)
                    except BlockingIOError:
                        break
                    packet_count += 1
                    byte_count += len(payload)
                    per_port[replay_port][0] += 1
                    per_port[replay_port][1] += len(payload)
            now = time.monotonic()
            if now - last_report >= args.report_interval:
                elapsed = now - start
                mbps = (byte_count * 8.0 / elapsed / 1_000_000.0) if elapsed > 0.0 else 0.0
                print(f"packets={packet_count} payload_bytes={byte_count} elapsed_s={elapsed:.3f} payload_mbps={mbps:.6f}")
                last_report = now
    except KeyboardInterrupt:
        elapsed = time.monotonic() - start
        print("stopped")
        print(f"packets={packet_count}")
        print(f"payload_bytes={byte_count}")
        print(f"elapsed_s={elapsed:.6f}")
        if elapsed > 0.0:
            print(f"payload_mbps={byte_count * 8.0 / elapsed / 1_000_000.0:.6f}")
        busiest = sorted(per_port.items(), key=lambda item: (item[1][1], item[1][0]), reverse=True)[:20]
        for replay_port, stats in busiest:
            print(f"port={replay_port} packets={stats[0]} payload_bytes={stats[1]}")
    finally:
        for sock in sockets:
            sock.close()


if __name__ == "__main__":
    main()
