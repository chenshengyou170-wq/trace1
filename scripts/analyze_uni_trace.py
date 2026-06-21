#!/usr/bin/env python3
"""从单目标视角分析 UNI 数据集中的报文轨迹。

脚本会直接从 tar 包中流式读取 pcap 分片，先筛选候选目标地址，
再对选中的目标导出 packet/flow 摘要，并额外生成可用于后续回放的
UDP schedule。
"""

import argparse
import csv
import gzip
import json
import math
import os
import socket
import struct
import tarfile
from collections import defaultdict
from statistics import mean

# Matplotlib 在当前工作区里需要一个可写的缓存目录。
os.environ.setdefault("MPLCONFIGDIR", os.path.join(os.getcwd(), "tmp", "mpl"))

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np


# PCAP 魔数 -> (字节序, 每秒的时间戳刻度)。
PCAP_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
}


def ensure_dir(path):
    os.makedirs(path, exist_ok=True)


def inet_ntoa(raw):
    return socket.inet_ntoa(raw)


def percentile(values, q):
    if not values:
        return 0.0
    return float(np.percentile(np.asarray(values, dtype=np.float64), q))


def gini(values):
    if not values:
        return 0.0
    arr = np.sort(np.asarray(values, dtype=np.float64))
    if arr.size == 0 or float(arr.sum()) == 0.0:
        return 0.0
    index = np.arange(1, arr.size + 1, dtype=np.float64)
    return float((2.0 * np.sum(index * arr)) / (arr.size * np.sum(arr)) - (arr.size + 1.0) / arr.size)


def top_share(values, fraction):
    if not values:
        return 0.0
    arr = sorted(values, reverse=True)
    take = max(1, int(math.ceil(len(arr) * fraction)))
    total = sum(arr)
    return float(sum(arr[:take]) / total) if total else 0.0


def proto_name(proto):
    if proto == 6:
        return "TCP"
    if proto == 17:
        return "UDP"
    return f"IP{proto}"


def parse_ipv4_packet(raw_packet):
    """提取后续 packet 和 flow 统计所需的 IPv4 元数据。"""
    if len(raw_packet) < 14:
        return None

    ethertype = struct.unpack("!H", raw_packet[12:14])[0]
    l2_len = 14
    # UNI 数据里有一部分以太网帧带有 802.1Q VLAN 标签。
    if ethertype == 0x8100:
        if len(raw_packet) < 18:
            return None
        ethertype = struct.unpack("!H", raw_packet[16:18])[0]
        l2_len = 18

    if ethertype != 0x0800 or len(raw_packet) < l2_len + 20:
        return None

    ip = raw_packet[l2_len:]
    version = ip[0] >> 4
    ihl = (ip[0] & 0x0F) * 4
    if version != 4 or ihl < 20 or len(ip) < ihl:
        return None

    total_len = struct.unpack("!H", ip[2:4])[0]
    proto = ip[9]
    src_ip = inet_ntoa(ip[12:16])
    dst_ip = inet_ntoa(ip[16:20])

    src_port = None
    dst_port = None
    l4_len = 0
    if proto in (6, 17) and len(ip) >= ihl + 4:
        src_port, dst_port = struct.unpack("!HH", ip[ihl:ihl + 4])
        if proto == 17 and len(ip) >= ihl + 8:
            l4_len = 8
        elif proto == 6 and len(ip) >= ihl + 13:
            l4_len = ((ip[ihl + 12] >> 4) & 0x0F) * 4

    payload_len = max(total_len - ihl - l4_len, 0)
    return {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "proto": proto,
        "src_port": src_port,
        "dst_port": dst_port,
        "ip_len": total_len,
        "payload_len": payload_len,
        "l2_len": l2_len,
    }


def iter_archive_packets(archive_path):
    """直接遍历 tar 包中的 IPv4 报文，不先把分片解压到磁盘。"""
    with tarfile.open(archive_path, "r:gz") as archive:
        for member in archive.getmembers():
            if not member.isfile():
                continue
            extracted = archive.extractfile(member)
            if extracted is None:
                continue
            yield from iter_pcap_packets(extracted, member.name)


def iter_pcap_packets(fileobj, member_name):
    """遍历单个 pcap 分片，并把时间戳统一转换成秒和微秒。"""
    global_header = fileobj.read(24)
    if len(global_header) < 24:
        return
    magic = global_header[:4]
    if magic not in PCAP_MAGIC:
        raise ValueError(f"Unsupported pcap magic in {member_name}: {magic!r}")
    endian, ts_scale = PCAP_MAGIC[magic]
    packet_header = struct.Struct(endian + "IIII")

    while True:
        header = fileobj.read(16)
        if not header:
            break
        if len(header) < 16:
            raise ValueError(f"Truncated packet header in {member_name}")
        ts_sec, ts_frac, incl_len, orig_len = packet_header.unpack(header)
        raw_packet = fileobj.read(incl_len)
        if len(raw_packet) < incl_len:
            raise ValueError(f"Truncated packet body in {member_name}")
        parsed = parse_ipv4_packet(raw_packet)
        if parsed is None:
            continue
        yield {
            "member": member_name,
            "ts_sec": ts_sec,
            "ts_usec": int(ts_frac / (ts_scale / 1_000_000)),
            "ts": ts_sec + (ts_frac / ts_scale),
            "captured_len": incl_len,
            "orig_len": orig_len,
            "wire_len": orig_len,
            "raw_packet": raw_packet,
            **parsed,
        }


class PcapWriter:
    """把第二轮筛选出的报文写入一个较小的 pcap 文件。"""

    def __init__(self, path):
        self._fh = open(path, "wb")
        self._fh.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))

    def write(self, ts_sec, ts_usec, raw_packet, orig_len=None):
        incl_len = len(raw_packet)
        self._fh.write(struct.pack("<IIII", ts_sec, ts_usec, incl_len, orig_len or incl_len))
        self._fh.write(raw_packet)

    def close(self):
        self._fh.close()


def summarize_destinations(archive_path):
    """第一轮扫描：按目标 IP 聚合粗粒度流量统计。"""
    stats = {}
    total_packets = 0
    total_wire_bytes = 0
    for packet in iter_archive_packets(archive_path):
        total_packets += 1
        total_wire_bytes += packet["wire_len"]
        dst = packet["dst_ip"]
        if dst not in stats:
            stats[dst] = {
                "packets": 0,
                "wire_bytes": 0,
                "ip_bytes": 0,
                "udp_packets": 0,
                "udp_wire_bytes": 0,
                "tcp_packets": 0,
                "tcp_wire_bytes": 0,
                "other_packets": 0,
                "first_ts": packet["ts"],
                "last_ts": packet["ts"],
            }
        agg = stats[dst]
        agg["packets"] += 1
        agg["wire_bytes"] += packet["wire_len"]
        agg["ip_bytes"] += packet["ip_len"]
        agg["first_ts"] = min(agg["first_ts"], packet["ts"])
        agg["last_ts"] = max(agg["last_ts"], packet["ts"])
        if packet["proto"] == 17:
            agg["udp_packets"] += 1
            agg["udp_wire_bytes"] += packet["wire_len"]
        elif packet["proto"] == 6:
            agg["tcp_packets"] += 1
            agg["tcp_wire_bytes"] += packet["wire_len"]
        else:
            agg["other_packets"] += 1
    return stats, total_packets, total_wire_bytes


def write_top_destinations(stats, out_csv, limit):
    rows = []
    for dst, agg in stats.items():
        duration = max(agg["last_ts"] - agg["first_ts"], 0.0)
        udp_ratio = (agg["udp_wire_bytes"] / agg["wire_bytes"]) if agg["wire_bytes"] else 0.0
        rows.append(
            {
                "dst_ip": dst,
                "packets": agg["packets"],
                "wire_bytes": agg["wire_bytes"],
                "ip_bytes": agg["ip_bytes"],
                "duration_s": duration,
                "udp_packets": agg["udp_packets"],
                "udp_wire_bytes": agg["udp_wire_bytes"],
                "tcp_packets": agg["tcp_packets"],
                "tcp_wire_bytes": agg["tcp_wire_bytes"],
                "udp_byte_ratio": udp_ratio,
            }
        )
    rows.sort(key=lambda row: (row["wire_bytes"], row["packets"]), reverse=True)
    with open(out_csv, "w", newline="") as fh:
        writer = csv.DictWriter(
            fh,
            fieldnames=[
                "dst_ip",
                "packets",
                "wire_bytes",
                "ip_bytes",
                "duration_s",
                "udp_packets",
                "udp_wire_bytes",
                "tcp_packets",
                "tcp_wire_bytes",
                "udp_byte_ratio",
            ],
        )
        writer.writeheader()
        for row in rows[:limit]:
            writer.writerow(row)
    return rows


def choose_target_destination(rows):
    """优先选择 UDP 占比高且体量大的目标，简化后续回放流程。"""
    udp_first = sorted(
        rows,
        key=lambda row: (row["udp_wire_bytes"], row["udp_packets"], row["wire_bytes"]),
        reverse=True,
    )
    for row in udp_first:
        if row["udp_packets"] > 0 and row["udp_wire_bytes"] >= row["tcp_wire_bytes"]:
            return row["dst_ip"], "largest UDP-dominant destination"
    best = rows[0]
    return best["dst_ip"], "largest destination overall"


def analyze_target(archive_path, target_dst, output_dir, bin_sizes_us):
    """第二轮扫描：为单个目标 IP 导出更细粒度的报文级结果。"""
    selected_pcap = PcapWriter(os.path.join(output_dir, "selected_dst.pcap"))
    selected_csv_path = os.path.join(output_dir, "selected_dst_packets.csv.gz")
    udp_schedule_path = os.path.join(output_dir, "selected_dst_udp_schedule.csv")
    selected_csv = gzip.open(selected_csv_path, "wt", newline="")
    udp_csv = open(udp_schedule_path, "w", newline="")

    packet_writer = csv.DictWriter(
        selected_csv,
        fieldnames=[
            "packet_index",
            "ts_s",
            "rel_ts_s",
            "member",
            "src_ip",
            "dst_ip",
            "proto",
            "src_port",
            "dst_port",
            "captured_len_bytes",
            "wire_len_bytes",
            "ip_len_bytes",
            "payload_len_bytes",
        ],
    )
    packet_writer.writeheader()

    udp_writer = csv.DictWriter(
        udp_csv,
        fieldnames=[
            "udp_index",
            "rel_ts_s",
            "dst_port",
            "payload_len_bytes",
            "ip_len_bytes",
            "wire_len_bytes",
        ],
    )
    udp_writer.writeheader()

    flow_stats = {}
    source_stats = defaultdict(lambda: [0, 0])
    dst_port_stats = defaultdict(lambda: [0, 0])
    # 对多个时间粒度分别保留每个桶内的报文数和字节数，用于 burstiness 统计。
    bin_stats = {size: defaultdict(lambda: [0, 0]) for size in bin_sizes_us}
    inter_arrivals_us = []

    base_ts = None
    last_ts = None
    packet_index = 0
    udp_index = 0

    total_packets = 0
    total_udp_packets = 0
    total_tcp_packets = 0
    total_wire_bytes = 0
    total_ip_bytes = 0
    first_ts = None
    last_selected_ts = None

    # 再扫描一遍归档文件，只保留打到目标地址的报文。
    for packet in iter_archive_packets(archive_path):
        if packet["dst_ip"] != target_dst:
            continue

        total_packets += 1
        total_wire_bytes += packet["wire_len"]
        total_ip_bytes += packet["ip_len"]
        first_ts = packet["ts"] if first_ts is None else min(first_ts, packet["ts"])
        last_selected_ts = packet["ts"] if last_selected_ts is None else max(last_selected_ts, packet["ts"])
        base_ts = packet["ts"] if base_ts is None else base_ts
        rel_ts = packet["ts"] - base_ts
        if last_ts is not None:
            inter_arrivals_us.append((packet["ts"] - last_ts) * 1_000_000.0)
        last_ts = packet["ts"]

        selected_pcap.write(packet["ts_sec"], packet["ts_usec"], packet["raw_packet"], packet["orig_len"])
        packet_writer.writerow(
            {
                "packet_index": packet_index,
                "ts_s": f"{packet['ts']:.6f}",
                "rel_ts_s": f"{rel_ts:.6f}",
                "member": packet["member"],
                "src_ip": packet["src_ip"],
                "dst_ip": packet["dst_ip"],
                "proto": proto_name(packet["proto"]),
                "src_port": packet["src_port"] if packet["src_port"] is not None else "",
                "dst_port": packet["dst_port"] if packet["dst_port"] is not None else "",
                "captured_len_bytes": packet["captured_len"],
                "wire_len_bytes": packet["wire_len"],
                "ip_len_bytes": packet["ip_len"],
                "payload_len_bytes": packet["payload_len"],
            }
        )

        if packet["proto"] == 17:
            total_udp_packets += 1
            udp_writer.writerow(
                {
                    "udp_index": udp_index,
                    "rel_ts_s": f"{rel_ts:.6f}",
                    "dst_port": packet["dst_port"] if packet["dst_port"] is not None else 0,
                    "payload_len_bytes": packet["payload_len"],
                    "ip_len_bytes": packet["ip_len"],
                    "wire_len_bytes": packet["wire_len"],
                }
            )
            udp_index += 1
        elif packet["proto"] == 6:
            total_tcp_packets += 1

        # 在单目标视角下，flow 仍然按标准五元组定义。
        flow_key = (
            packet["src_ip"],
            packet["dst_ip"],
            packet["src_port"] or 0,
            packet["dst_port"] or 0,
            packet["proto"],
        )
        if flow_key not in flow_stats:
            flow_stats[flow_key] = {
                "packets": 0,
                "wire_bytes": 0,
                "ip_bytes": 0,
                "first_ts": packet["ts"],
                "last_ts": packet["ts"],
            }
        flow = flow_stats[flow_key]
        flow["packets"] += 1
        flow["wire_bytes"] += packet["wire_len"]
        flow["ip_bytes"] += packet["ip_len"]
        flow["first_ts"] = min(flow["first_ts"], packet["ts"])
        flow["last_ts"] = max(flow["last_ts"], packet["ts"])

        source_stats[packet["src_ip"]][0] += 1
        source_stats[packet["src_ip"]][1] += packet["wire_len"]
        if packet["dst_port"] is not None:
            dst_port_stats[packet["dst_port"]][0] += 1
            dst_port_stats[packet["dst_port"]][1] += packet["wire_len"]

        for size_us, bucket in bin_stats.items():
            width_s = size_us / 1_000_000.0
            index = int(rel_ts / width_s)
            bucket[index][0] += 1
            bucket[index][1] += packet["wire_len"]

        packet_index += 1

    selected_pcap.close()
    selected_csv.close()
    udp_csv.close()

    duration_s = max((last_selected_ts - first_ts) if first_ts is not None and last_selected_ts is not None else 0.0, 0.0)
    flow_rows = []
    for flow_key, flow in flow_stats.items():
        src_ip, dst_ip, src_port, dst_port, proto = flow_key
        flow_rows.append(
            {
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": src_port,
                "dst_port": dst_port,
                "proto": proto_name(proto),
                "packets": flow["packets"],
                "wire_bytes": flow["wire_bytes"],
                "ip_bytes": flow["ip_bytes"],
                "duration_s": max(flow["last_ts"] - flow["first_ts"], 0.0),
            }
        )
    flow_rows.sort(key=lambda row: (row["wire_bytes"], row["packets"]), reverse=True)

    # 更细的明细结果单独落盘，避免 summary JSON 过大。
    with open(os.path.join(output_dir, "selected_dst_flows.csv"), "w", newline="") as fh:
        writer = csv.DictWriter(
            fh,
            fieldnames=[
                "src_ip",
                "dst_ip",
                "src_port",
                "dst_port",
                "proto",
                "packets",
                "wire_bytes",
                "ip_bytes",
                "duration_s",
            ],
        )
        writer.writeheader()
        for row in flow_rows:
            writer.writerow(row)

    with open(os.path.join(output_dir, "selected_dst_top_sources.csv"), "w", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["src_ip", "packets", "wire_bytes"])
        for src_ip, values in sorted(source_stats.items(), key=lambda item: (item[1][1], item[1][0]), reverse=True)[:50]:
            writer.writerow([src_ip, values[0], values[1]])

    with open(os.path.join(output_dir, "selected_dst_ports.csv"), "w", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["dst_port", "packets", "wire_bytes"])
        for dst_port, values in sorted(dst_port_stats.items(), key=lambda item: (item[1][1], item[1][0]), reverse=True):
            writer.writerow([dst_port, values[0], values[1]])

    flow_bytes = [row["wire_bytes"] for row in flow_rows]
    flow_packets = [row["packets"] for row in flow_rows]

    burstiness = {}
    for size_us, bucket in bin_stats.items():
        total_bins = max(int(math.ceil(duration_s / (size_us / 1_000_000.0))), 1) if duration_s > 0 else 1
        pkt_values = [values[0] for values in bucket.values()]
        byte_values = [values[1] for values in bucket.values()]
        mean_bytes = total_wire_bytes / total_bins if total_bins else 0.0
        mean_packets = total_packets / total_bins if total_bins else 0.0
        sq_sum_bytes = float(sum(value * value for value in byte_values))
        sq_sum_packets = float(sum(value * value for value in pkt_values))
        std_bytes = math.sqrt(max((sq_sum_bytes / total_bins) - (mean_bytes * mean_bytes), 0.0))
        std_packets = math.sqrt(max((sq_sum_packets / total_bins) - (mean_packets * mean_packets), 0.0))
        burstiness[str(size_us)] = {
            "bin_size_us": size_us,
            "total_bins": total_bins,
            "active_bins": len(bucket),
            "active_bin_fraction": (len(bucket) / total_bins) if total_bins else 0.0,
            "mean_bytes_per_bin": mean_bytes,
            "std_bytes_per_bin": std_bytes,
            "cv_bytes_per_bin": (std_bytes / mean_bytes) if mean_bytes else 0.0,
            "max_bytes_per_bin": max(byte_values) if byte_values else 0,
            "max_over_mean_bytes": (max(byte_values) / mean_bytes) if byte_values and mean_bytes else 0.0,
            "p99_nonzero_bytes_per_bin": percentile(byte_values, 99),
            "mean_packets_per_bin": mean_packets,
            "std_packets_per_bin": std_packets,
            "cv_packets_per_bin": (std_packets / mean_packets) if mean_packets else 0.0,
            "max_packets_per_bin": max(pkt_values) if pkt_values else 0,
            "max_over_mean_packets": (max(pkt_values) / mean_packets) if pkt_values and mean_packets else 0.0,
            "p99_nonzero_packets_per_bin": percentile(pkt_values, 99),
        }

    summary = {
        "target_dst_ip": target_dst,
        "total_packets": total_packets,
        "total_udp_packets": total_udp_packets,
        "total_tcp_packets": total_tcp_packets,
        "total_wire_bytes": total_wire_bytes,
        "total_ip_bytes": total_ip_bytes,
        "capture_duration_s": duration_s,
        "packets_per_second": (total_packets / duration_s) if duration_s else 0.0,
        "wire_mbps": (total_wire_bytes * 8.0 / duration_s / 1_000_000.0) if duration_s else 0.0,
        "flow_count": len(flow_rows),
        "udp_replayable": total_udp_packets > 0,
        "flow_size_skew": {
            "gini_wire_bytes": gini(flow_bytes),
            "gini_packets": gini(flow_packets),
            "top_1pct_flow_share_wire_bytes": top_share(flow_bytes, 0.01),
            "top_10pct_flow_share_wire_bytes": top_share(flow_bytes, 0.10),
            "wire_bytes_p50": percentile(flow_bytes, 50),
            "wire_bytes_p90": percentile(flow_bytes, 90),
            "wire_bytes_p99": percentile(flow_bytes, 99),
            "packets_p50": percentile(flow_packets, 50),
            "packets_p90": percentile(flow_packets, 90),
            "packets_p99": percentile(flow_packets, 99),
        },
        "inter_arrival_us": {
            "count": len(inter_arrivals_us),
            "mean": mean(inter_arrivals_us) if inter_arrivals_us else 0.0,
            "p50": percentile(inter_arrivals_us, 50),
            "p90": percentile(inter_arrivals_us, 90),
            "p99": percentile(inter_arrivals_us, 99),
            "cv": (float(np.std(inter_arrivals_us)) / float(np.mean(inter_arrivals_us)))
            if inter_arrivals_us and float(np.mean(inter_arrivals_us)) > 0.0
            else 0.0,
        },
        "burstiness": burstiness,
    }

    with open(os.path.join(output_dir, "selected_dst_summary.json"), "w") as fh:
        json.dump(summary, fh, indent=2, sort_keys=True)

    write_markdown_summary(summary, flow_rows[:20], output_dir)
    plot_top_destinations(
        os.path.join(output_dir, "selected_dst_top_sources.csv"),
        os.path.join(output_dir, "selected_dst_top_sources.png"),
        "Top sources to selected destination",
    )
    plot_flow_ccdf(flow_bytes, os.path.join(output_dir, "selected_dst_flow_bytes_ccdf.png"))
    plot_interarrival(inter_arrivals_us, os.path.join(output_dir, "selected_dst_interarrival_hist.png"))
    plot_burst_series(bin_stats, duration_s, os.path.join(output_dir, "selected_dst_burst_1ms_first5s.png"))

    return summary


def write_markdown_summary(summary, top_flows, output_dir):
    path = os.path.join(output_dir, "selected_dst_summary.md")
    with open(path, "w") as fh:
        fh.write(f"# Selected destination analysis: {summary['target_dst_ip']}\n\n")
        fh.write("## High-level summary\n\n")
        fh.write(f"- Packets: {summary['total_packets']:,}\n")
        fh.write(f"- UDP packets: {summary['total_udp_packets']:,}\n")
        fh.write(f"- TCP packets: {summary['total_tcp_packets']:,}\n")
        fh.write(f"- Capture duration: {summary['capture_duration_s']:.6f} s\n")
        fh.write(f"- Mean rate: {summary['wire_mbps']:.3f} Mb/s\n")
        fh.write(f"- Flow count: {summary['flow_count']:,}\n")
        fh.write(f"- UDP replayable: {summary['udp_replayable']}\n\n")

        skew = summary["flow_size_skew"]
        fh.write("## Flow-size skew\n\n")
        fh.write(f"- Gini over flow wire-bytes: {skew['gini_wire_bytes']:.4f}\n")
        fh.write(f"- Top 1% flows carry {skew['top_1pct_flow_share_wire_bytes'] * 100.0:.2f}% of bytes\n")
        fh.write(f"- Top 10% flows carry {skew['top_10pct_flow_share_wire_bytes'] * 100.0:.2f}% of bytes\n")
        fh.write(f"- Flow wire-bytes p50/p90/p99: {skew['wire_bytes_p50']:.1f} / {skew['wire_bytes_p90']:.1f} / {skew['wire_bytes_p99']:.1f}\n\n")

        iat = summary["inter_arrival_us"]
        fh.write("## Burstiness\n\n")
        fh.write(f"- Inter-arrival mean/p50/p90/p99 (us): {iat['mean']:.3f} / {iat['p50']:.3f} / {iat['p90']:.3f} / {iat['p99']:.3f}\n")
        fh.write(f"- Inter-arrival CV: {iat['cv']:.3f}\n")
        for size_us in sorted(summary["burstiness"], key=int):
            burst = summary["burstiness"][size_us]
            fh.write(
                f"- {size_us} us bins: active={burst['active_bin_fraction'] * 100.0:.4f}% "
                f"cv_bytes={burst['cv_bytes_per_bin']:.3f} max/mean_bytes={burst['max_over_mean_bytes']:.3f}\n"
            )
        fh.write("\n## Top flows by wire bytes\n\n")
        fh.write("| rank | src_ip | src_port | dst_port | proto | packets | wire_bytes |\n")
        fh.write("| --- | --- | --- | --- | --- | ---: | ---: |\n")
        for idx, row in enumerate(top_flows, start=1):
            fh.write(
                f"| {idx} | {row['src_ip']} | {row['src_port']} | {row['dst_port']} | {row['proto']} | "
                f"{row['packets']} | {row['wire_bytes']} |\n"
            )


def plot_top_destinations(csv_path, png_path, title):
    labels = []
    values = []
    with open(csv_path, newline="") as fh:
        reader = csv.DictReader(fh)
        for idx, row in enumerate(reader):
            if idx >= 10:
                break
            labels.append(row[reader.fieldnames[0]])
            values.append(int(row["wire_bytes"]))
    if not values:
        return
    plt.figure(figsize=(12, 5))
    plt.bar(range(len(values)), values)
    plt.xticks(range(len(values)), labels, rotation=45, ha="right")
    plt.ylabel("wire bytes")
    plt.title(title)
    plt.tight_layout()
    plt.savefig(png_path, dpi=160)
    plt.close()


def plot_flow_ccdf(flow_bytes, png_path):
    if not flow_bytes:
        return
    arr = np.sort(np.asarray(flow_bytes, dtype=np.float64))
    arr = arr[arr > 0]
    if arr.size == 0:
        return
    ccdf = 1.0 - (np.arange(1, arr.size + 1) / arr.size)
    plt.figure(figsize=(8, 5))
    plt.loglog(arr, np.maximum(ccdf, 1.0 / arr.size))
    plt.xlabel("flow wire bytes")
    plt.ylabel("CCDF")
    plt.title("Flow-size CCDF for selected destination")
    plt.tight_layout()
    plt.savefig(png_path, dpi=160)
    plt.close()


def plot_interarrival(inter_arrivals_us, png_path):
    if not inter_arrivals_us:
        return
    values = np.asarray(inter_arrivals_us, dtype=np.float64)
    values = values[values >= 0.0]
    if values.size == 0:
        return
    plt.figure(figsize=(8, 5))
    plt.hist(values, bins=100, log=True)
    plt.xlabel("inter-arrival time (us)")
    plt.ylabel("count")
    plt.title("Packet inter-arrival histogram")
    plt.tight_layout()
    plt.savefig(png_path, dpi=160)
    plt.close()


def plot_burst_series(bin_stats, duration_s, png_path):
    # 1 ms 粒度通常在可读性和噪声之间更平衡，适合画概览图。
    if 1000 not in bin_stats or duration_s <= 0.0:
        return
    bucket = bin_stats[1000]
    if not bucket:
        return
    window_s = min(5.0, duration_s)
    max_idx = int(math.ceil(window_s / 0.001))
    x = np.arange(max_idx)
    y = np.zeros(max_idx, dtype=np.float64)
    for idx, values in bucket.items():
        if 0 <= idx < max_idx:
            y[idx] = values[1]
    plt.figure(figsize=(12, 4))
    plt.plot(x / 1000.0, y, linewidth=0.8)
    plt.xlabel("relative time (s)")
    plt.ylabel("wire bytes per 1 ms")
    plt.title("Burstiness view: first 5 seconds at 1 ms bins")
    plt.tight_layout()
    plt.savefig(png_path, dpi=160)
    plt.close()


def plot_global_top_destinations(rows, png_path):
    labels = [row["dst_ip"] for row in rows[:10]]
    values = [row["wire_bytes"] for row in rows[:10]]
    if not values:
        return
    plt.figure(figsize=(12, 5))
    plt.bar(range(len(values)), values)
    plt.xticks(range(len(values)), labels, rotation=45, ha="right")
    plt.ylabel("wire bytes")
    plt.title("Top 10 destinations by wire bytes")
    plt.tight_layout()
    plt.savefig(png_path, dpi=160)
    plt.close()


def main():
    parser = argparse.ArgumentParser(description="Analyze UNI traces for single-destination flow skew and burstiness.")
    parser.add_argument("--archive", required=True, help="Path to UNI tar.gz archive.")
    parser.add_argument("--output-dir", required=True, help="Directory for analysis outputs.")
    parser.add_argument("--target-dst-ip", default=None, help="Anonymous destination IP to analyze. If omitted, choose a replayable candidate.")
    parser.add_argument("--top-limit", type=int, default=200, help="How many top destinations to export.")
    parser.add_argument(
        "--bin-sizes-us",
        default="100,1000,10000",
        help="Comma-separated burstiness bin sizes in microseconds.",
    )
    args = parser.parse_args()

    ensure_dir(args.output_dir)
    ensure_dir(os.path.join(os.getcwd(), "tmp", "mpl"))
    bin_sizes_us = [int(part) for part in args.bin_sizes_us.split(",") if part.strip()]

    dest_stats, total_packets, total_wire_bytes = summarize_destinations(args.archive)
    rows = write_top_destinations(dest_stats, os.path.join(args.output_dir, "top_destinations.csv"), args.top_limit)
    plot_global_top_destinations(rows, os.path.join(args.output_dir, "top_destinations.png"))

    if not rows:
        raise SystemExit("No IPv4 packets found in archive.")

    reason = "user-specified destination"
    target_dst = args.target_dst_ip
    if not target_dst:
        target_dst, reason = choose_target_destination(rows)

    with open(os.path.join(args.output_dir, "selection.json"), "w") as fh:
        json.dump(
            {
                "archive": args.archive,
                "total_packets": total_packets,
                "total_wire_bytes": total_wire_bytes,
                "selected_dst_ip": target_dst,
                "selection_reason": reason,
            },
            fh,
            indent=2,
            sort_keys=True,
        )

    summary = analyze_target(args.archive, target_dst, args.output_dir, bin_sizes_us)
    print(json.dumps({"selected_dst_ip": target_dst, "selection_reason": reason, **summary}, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
