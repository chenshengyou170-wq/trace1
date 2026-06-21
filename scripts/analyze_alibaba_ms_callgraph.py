#!/usr/bin/env python3
"""从单个下游服务视角分析 Alibaba MSCallGraph 分片。

整体流程和 UNI 报文分析类似：先筛出体量较大的下游服务，
再对选中的目标导出更细的 record/flow 统计结果。
"""

import argparse
import csv
import gzip
import json
import math
import os
from collections import Counter, defaultdict
from statistics import mean

# Matplotlib 在当前工作区里需要一个可写的缓存目录。
os.environ.setdefault("MPLCONFIGDIR", os.path.join(os.getcwd(), "tmp", "mpl"))

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np


def ensure_dir(path):
    os.makedirs(path, exist_ok=True)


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


def normalize_text(value):
    """把数据集里的占位字符串统一规整为空值。"""
    if value is None:
        return ""
    value = value.strip()
    if value in {"", "NAN", "(?)"}:
        return ""
    return value


def iter_call_rows(paths):
    """从一个或多个 MSCallGraph CSV 分片中产出规整后的调用记录。"""
    for path in paths:
        with open(path, newline="") as fh:
            reader = csv.DictReader(fh)
            for row in reader:
                dm = normalize_text(row.get("dm"))
                if not dm:
                    continue
                um = normalize_text(row.get("um"))
                rpctype = normalize_text(row.get("rpctype")) or "unknown"
                interface = normalize_text(row.get("interface"))
                try:
                    ts_ms = int(row["timestamp"])
                except (KeyError, TypeError, ValueError):
                    continue
                try:
                    rt_ms = int(row["rt"])
                except (KeyError, TypeError, ValueError):
                    rt_ms = 0
                yield {
                    "source_file": path,
                    "traceid": row.get("traceid", ""),
                    "timestamp_ms": ts_ms,
                    "rpcid": row.get("rpcid", ""),
                    "um": um,
                    "rpctype": rpctype,
                    "dm": dm,
                    "interface": interface,
                    "rt_ms": rt_ms,
                }


def summarize_downstreams(paths):
    """第一轮扫描：按下游服务聚合粗粒度调用统计。"""
    stats = {}
    total_rows = 0
    for row in iter_call_rows(paths):
        total_rows += 1
        dm = row["dm"]
        agg = stats.get(dm)
        if agg is None:
            agg = {
                "calls": 0,
                "ums": set(),
                "rpctypes": Counter(),
                "interfaces": set(),
                "first_ts_ms": row["timestamp_ms"],
                "last_ts_ms": row["timestamp_ms"],
            }
            stats[dm] = agg
        agg["calls"] += 1
        if row["um"]:
            agg["ums"].add(row["um"])
        if row["interface"]:
            agg["interfaces"].add(row["interface"])
        agg["rpctypes"][row["rpctype"]] += 1
        agg["first_ts_ms"] = min(agg["first_ts_ms"], row["timestamp_ms"])
        agg["last_ts_ms"] = max(agg["last_ts_ms"], row["timestamp_ms"])
    return stats, total_rows


def write_top_downstreams(stats, out_csv, limit):
    rows = []
    for dm, agg in stats.items():
        duration_ms = max(agg["last_ts_ms"] - agg["first_ts_ms"], 0)
        rows.append(
            {
                "dm": dm,
                "calls": agg["calls"],
                "unique_ums": len(agg["ums"]),
                "unique_interfaces": len(agg["interfaces"]),
                "duration_ms": duration_ms,
                "top_rpctype": agg["rpctypes"].most_common(1)[0][0] if agg["rpctypes"] else "",
                "top_rpctype_calls": agg["rpctypes"].most_common(1)[0][1] if agg["rpctypes"] else 0,
            }
        )
    rows.sort(key=lambda row: (row["calls"], row["unique_ums"], row["unique_interfaces"]), reverse=True)
    with open(out_csv, "w", newline="") as fh:
        writer = csv.DictWriter(
            fh,
            fieldnames=[
                "dm",
                "calls",
                "unique_ums",
                "unique_interfaces",
                "duration_ms",
                "top_rpctype",
                "top_rpctype_calls",
            ],
        )
        writer.writeheader()
        for row in rows[:limit]:
            writer.writerow(row)
    return rows


def choose_target_downstream(rows):
    """优先选择 fan-in 更高的下游，而不只看原始调用量。"""
    def score(row):
        return (
            min(row["unique_ums"], 64),
            row["calls"] * math.log1p(row["unique_ums"]),
            row["calls"],
        )

    best = max(rows, key=score)
    return best["dm"], "high fan-in downstream by unique UMs and call volume"


def analyze_target(paths, target_dm, output_dir, bin_sizes_ms):
    """第二轮扫描：导出单个下游服务的详细记录和摘要。"""
    ensure_dir(output_dir)
    selected_csv_path = os.path.join(output_dir, "selected_dm_records.csv.gz")
    selected_csv = gzip.open(selected_csv_path, "wt", newline="")
    record_writer = csv.DictWriter(
        selected_csv,
        fieldnames=[
            "record_index",
            "timestamp_ms",
            "rel_ts_ms",
            "traceid",
            "rpcid",
            "um",
            "dm",
            "rpctype",
            "interface",
            "rt_ms",
            "source_file",
        ],
    )
    record_writer.writeheader()

    flow_stats = {}
    upstream_stats = defaultdict(int)
    interface_stats = defaultdict(int)
    rpctype_stats = Counter()
    # 在多个时间粒度下保留调用计数，后面用于 burstiness 汇总。
    bin_stats = {size: defaultdict(int) for size in bin_sizes_ms}
    timestamps = []
    rt_positive = []

    total_calls = 0
    first_ts_ms = None
    last_ts_ms = None
    base_ts_ms = None

    # 再扫描一遍 CSV 分片，只保留打到目标下游服务的调用。
    for row in iter_call_rows(paths):
        if row["dm"] != target_dm:
            continue
        total_calls += 1
        ts_ms = row["timestamp_ms"]
        first_ts_ms = ts_ms if first_ts_ms is None else min(first_ts_ms, ts_ms)
        last_ts_ms = ts_ms if last_ts_ms is None else max(last_ts_ms, ts_ms)
        base_ts_ms = ts_ms if base_ts_ms is None else base_ts_ms
        rel_ts_ms = ts_ms - base_ts_ms

        timestamps.append(ts_ms)
        if row["rt_ms"] > 0:
            rt_positive.append(row["rt_ms"])

        record_writer.writerow(
            {
                "record_index": total_calls - 1,
                "timestamp_ms": ts_ms,
                "rel_ts_ms": rel_ts_ms,
                "traceid": row["traceid"],
                "rpcid": row["rpcid"],
                "um": row["um"],
                "dm": row["dm"],
                "rpctype": row["rpctype"],
                "interface": row["interface"],
                "rt_ms": row["rt_ms"],
                "source_file": row["source_file"],
            }
        )

        # 这里用 caller、callee、RPC type 和 interface 近似定义一个逻辑 flow。
        flow_key = (row["um"], row["dm"], row["rpctype"], row["interface"])
        flow = flow_stats.get(flow_key)
        if flow is None:
            flow = {
                "calls": 0,
                "first_ts_ms": ts_ms,
                "last_ts_ms": ts_ms,
            }
            flow_stats[flow_key] = flow
        flow["calls"] += 1
        flow["first_ts_ms"] = min(flow["first_ts_ms"], ts_ms)
        flow["last_ts_ms"] = max(flow["last_ts_ms"], ts_ms)

        if row["um"]:
            upstream_stats[row["um"]] += 1
        if row["interface"]:
            interface_stats[row["interface"]] += 1
        rpctype_stats[row["rpctype"]] += 1

        for size_ms, bucket in bin_stats.items():
            bucket[int(rel_ts_ms / size_ms)] += 1

    selected_csv.close()

    timestamps.sort()
    inter_arrivals_ms = [
        timestamps[idx] - timestamps[idx - 1] for idx in range(1, len(timestamps)) if timestamps[idx] >= timestamps[idx - 1]
    ]

    flow_rows = []
    for flow_key, flow in flow_stats.items():
        um, dm, rpctype, interface = flow_key
        flow_rows.append(
            {
                "um": um,
                "dm": dm,
                "rpctype": rpctype,
                "interface": interface,
                "calls": flow["calls"],
                "duration_ms": max(flow["last_ts_ms"] - flow["first_ts_ms"], 0),
            }
        )
    flow_rows.sort(key=lambda row: (row["calls"], row["duration_ms"]), reverse=True)

    with open(os.path.join(output_dir, "selected_dm_flows.csv"), "w", newline="") as fh:
        writer = csv.DictWriter(
            fh,
            fieldnames=["um", "dm", "rpctype", "interface", "calls", "duration_ms"],
        )
        writer.writeheader()
        for row in flow_rows:
            writer.writerow(row)

    with open(os.path.join(output_dir, "selected_dm_top_upstreams.csv"), "w", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["um", "calls"])
        for um, calls in sorted(upstream_stats.items(), key=lambda item: item[1], reverse=True)[:100]:
            writer.writerow([um, calls])

    with open(os.path.join(output_dir, "selected_dm_interfaces.csv"), "w", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["interface", "calls"])
        for interface, calls in sorted(interface_stats.items(), key=lambda item: item[1], reverse=True)[:100]:
            writer.writerow([interface, calls])

    with open(os.path.join(output_dir, "selected_dm_rpctypes.csv"), "w", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["rpctype", "calls"])
        for rpctype, calls in rpctype_stats.most_common():
            writer.writerow([rpctype, calls])

    call_counts = [row["calls"] for row in flow_rows]
    duration_ms = max((last_ts_ms - first_ts_ms) if first_ts_ms is not None and last_ts_ms is not None else 0, 0)

    burstiness = {}
    for size_ms, bucket in bin_stats.items():
        total_bins = max(int(math.ceil(duration_ms / size_ms)), 1) if duration_ms > 0 else 1
        values = list(bucket.values())
        mean_calls = total_calls / total_bins if total_bins else 0.0
        sq_sum = float(sum(value * value for value in values))
        std_calls = math.sqrt(max((sq_sum / total_bins) - (mean_calls * mean_calls), 0.0))
        burstiness[str(size_ms)] = {
            "bin_size_ms": size_ms,
            "total_bins": total_bins,
            "active_bins": len(bucket),
            "active_bin_fraction": (len(bucket) / total_bins) if total_bins else 0.0,
            "mean_calls_per_bin": mean_calls,
            "std_calls_per_bin": std_calls,
            "cv_calls_per_bin": (std_calls / mean_calls) if mean_calls else 0.0,
            "max_calls_per_bin": max(values) if values else 0,
            "max_over_mean_calls": (max(values) / mean_calls) if values and mean_calls else 0.0,
            "p99_nonzero_calls_per_bin": percentile(values, 99),
        }

    summary = {
        "target_dm": target_dm,
        "total_calls": total_calls,
        "unique_ums": len(upstream_stats),
        "unique_interfaces": len(interface_stats),
        "capture_duration_ms": duration_ms,
        "calls_per_second": (total_calls * 1000.0 / duration_ms) if duration_ms else 0.0,
        "flow_count": len(flow_rows),
        "flow_size_skew": {
            "gini_calls": gini(call_counts),
            "top_1pct_flow_share_calls": top_share(call_counts, 0.01),
            "top_10pct_flow_share_calls": top_share(call_counts, 0.10),
            "calls_p50": percentile(call_counts, 50),
            "calls_p90": percentile(call_counts, 90),
            "calls_p99": percentile(call_counts, 99),
        },
        "inter_arrival_ms": {
            "count": len(inter_arrivals_ms),
            "mean": mean(inter_arrivals_ms) if inter_arrivals_ms else 0.0,
            "p50": percentile(inter_arrivals_ms, 50),
            "p90": percentile(inter_arrivals_ms, 90),
            "p99": percentile(inter_arrivals_ms, 99),
            "cv": (float(np.std(inter_arrivals_ms)) / float(np.mean(inter_arrivals_ms)))
            if inter_arrivals_ms and float(np.mean(inter_arrivals_ms)) > 0.0
            else 0.0,
        },
        "positive_rt_ms": {
            "count": len(rt_positive),
            "mean": mean(rt_positive) if rt_positive else 0.0,
            "p50": percentile(rt_positive, 50),
            "p90": percentile(rt_positive, 90),
            "p99": percentile(rt_positive, 99),
        },
        "rpctype_mix": dict(rpctype_stats),
        "burstiness": burstiness,
    }

    with open(os.path.join(output_dir, "selected_dm_summary.json"), "w") as fh:
        json.dump(summary, fh, indent=2, sort_keys=True)

    write_markdown_summary(summary, flow_rows[:20], output_dir)
    plot_top_counts(
        os.path.join(output_dir, "selected_dm_top_upstreams.csv"),
        os.path.join(output_dir, "selected_dm_top_upstreams.png"),
        "Top upstream services to selected downstream",
        "calls",
    )
    plot_flow_ccdf(call_counts, os.path.join(output_dir, "selected_dm_flow_calls_ccdf.png"))
    plot_interarrival(inter_arrivals_ms, os.path.join(output_dir, "selected_dm_interarrival_hist.png"))
    plot_burst_series(bin_stats, duration_ms, os.path.join(output_dir, "selected_dm_burst_10ms_first60s.png"))
    return summary


def write_markdown_summary(summary, top_flows, output_dir):
    path = os.path.join(output_dir, "selected_dm_summary.md")
    with open(path, "w") as fh:
        fh.write(f"# Selected downstream analysis: {summary['target_dm']}\n\n")
        fh.write("## High-level summary\n\n")
        fh.write(f"- Calls: {summary['total_calls']:,}\n")
        fh.write(f"- Unique upstream services: {summary['unique_ums']:,}\n")
        fh.write(f"- Unique interfaces: {summary['unique_interfaces']:,}\n")
        fh.write(f"- Capture duration: {summary['capture_duration_ms'] / 1000.0:.3f} s\n")
        fh.write(f"- Mean arrival rate: {summary['calls_per_second']:.3f} calls/s\n")
        fh.write(f"- Flow count: {summary['flow_count']:,}\n\n")

        skew = summary["flow_size_skew"]
        fh.write("## Flow-size skew\n\n")
        fh.write(f"- Gini over flow call counts: {skew['gini_calls']:.4f}\n")
        fh.write(f"- Top 1% flows carry {skew['top_1pct_flow_share_calls'] * 100.0:.2f}% of calls\n")
        fh.write(f"- Top 10% flows carry {skew['top_10pct_flow_share_calls'] * 100.0:.2f}% of calls\n")
        fh.write(f"- Flow calls p50/p90/p99: {skew['calls_p50']:.1f} / {skew['calls_p90']:.1f} / {skew['calls_p99']:.1f}\n\n")

        iat = summary["inter_arrival_ms"]
        fh.write("## Burstiness\n\n")
        fh.write(f"- Inter-arrival mean/p50/p90/p99 (ms): {iat['mean']:.3f} / {iat['p50']:.3f} / {iat['p90']:.3f} / {iat['p99']:.3f}\n")
        fh.write(f"- Inter-arrival CV: {iat['cv']:.3f}\n")
        for size_ms in sorted(summary["burstiness"], key=int):
            burst = summary["burstiness"][size_ms]
            fh.write(
                f"- {size_ms} ms bins: active={burst['active_bin_fraction'] * 100.0:.4f}% "
                f"cv_calls={burst['cv_calls_per_bin']:.3f} max/mean_calls={burst['max_over_mean_calls']:.3f}\n"
            )

        rt = summary["positive_rt_ms"]
        fh.write("\n## Positive RT\n\n")
        fh.write(f"- Positive RT samples: {rt['count']:,}\n")
        fh.write(f"- RT mean/p50/p90/p99 (ms): {rt['mean']:.3f} / {rt['p50']:.3f} / {rt['p90']:.3f} / {rt['p99']:.3f}\n")

        fh.write("\n## RPC Type Mix\n\n")
        for rpctype, calls in sorted(summary["rpctype_mix"].items(), key=lambda item: item[1], reverse=True):
            fh.write(f"- {rpctype}: {calls:,} calls\n")

        fh.write("\n## Top flows by calls\n\n")
        fh.write("| rank | um | rpctype | interface | calls |\n")
        fh.write("| --- | --- | --- | --- | ---: |\n")
        for idx, row in enumerate(top_flows, start=1):
            fh.write(
                f"| {idx} | {row['um']} | {row['rpctype']} | {row['interface']} | {row['calls']} |\n"
            )


def plot_top_counts(csv_path, png_path, title, y_label):
    labels = []
    values = []
    with open(csv_path, newline="") as fh:
        reader = csv.DictReader(fh)
        for idx, row in enumerate(reader):
            if idx >= 10:
                break
            labels.append(row[reader.fieldnames[0]])
            values.append(int(row[reader.fieldnames[1]]))
    if not values:
        return
    plt.figure(figsize=(12, 5))
    plt.bar(range(len(values)), values)
    plt.xticks(range(len(values)), labels, rotation=45, ha="right")
    plt.ylabel(y_label)
    plt.title(title)
    plt.tight_layout()
    plt.savefig(png_path, dpi=160)
    plt.close()


def plot_flow_ccdf(flow_calls, png_path):
    if not flow_calls:
        return
    arr = np.sort(np.asarray(flow_calls, dtype=np.float64))
    arr = arr[arr > 0]
    if arr.size == 0:
        return
    ccdf = 1.0 - (np.arange(1, arr.size + 1) / arr.size)
    plt.figure(figsize=(8, 5))
    plt.loglog(arr, np.maximum(ccdf, 1.0 / arr.size))
    plt.xlabel("flow calls")
    plt.ylabel("CCDF")
    plt.title("Flow-size CCDF for selected downstream")
    plt.tight_layout()
    plt.savefig(png_path, dpi=160)
    plt.close()


def plot_interarrival(inter_arrivals_ms, png_path):
    if not inter_arrivals_ms:
        return
    values = np.asarray(inter_arrivals_ms, dtype=np.float64)
    values = values[values >= 0.0]
    if values.size == 0:
        return
    plt.figure(figsize=(8, 5))
    plt.hist(values, bins=100, log=True)
    plt.xlabel("inter-arrival time (ms)")
    plt.ylabel("count")
    plt.title("Call inter-arrival histogram")
    plt.tight_layout()
    plt.savefig(png_path, dpi=160)
    plt.close()


def plot_burst_series(bin_stats, duration_ms, png_path):
    # 对这个调用图数据集来说，10 ms 粒度通常比较适合作为突发性概览图。
    if 10 not in bin_stats or duration_ms <= 0.0:
        return
    bucket = bin_stats[10]
    if not bucket:
        return
    window_ms = min(60_000.0, duration_ms)
    max_idx = int(math.ceil(window_ms / 10.0))
    x = np.arange(max_idx)
    y = np.zeros(max_idx, dtype=np.float64)
    for idx, value in bucket.items():
        if 0 <= idx < max_idx:
            y[idx] = value
    plt.figure(figsize=(12, 4))
    plt.plot(x * 0.01, y, linewidth=0.8)
    plt.xlabel("relative time (s)")
    plt.ylabel("calls per 10 ms")
    plt.title("Burstiness view: first 60 seconds at 10 ms bins")
    plt.tight_layout()
    plt.savefig(png_path, dpi=160)
    plt.close()


def plot_global_top_downstreams(rows, png_path):
    labels = [row["dm"] for row in rows[:10]]
    values = [row["calls"] for row in rows[:10]]
    if not values:
        return
    plt.figure(figsize=(12, 5))
    plt.bar(range(len(values)), values)
    plt.xticks(range(len(values)), labels, rotation=45, ha="right")
    plt.ylabel("calls")
    plt.title("Top 10 downstream services by call count")
    plt.tight_layout()
    plt.savefig(png_path, dpi=160)
    plt.close()


def main():
    parser = argparse.ArgumentParser(
        description="Analyze Alibaba microservice call graph shards for single-downstream skew and burstiness."
    )
    parser.add_argument("--inputs", nargs="+", required=True, help="One or more MSCallGraph_*.csv paths.")
    parser.add_argument("--output-dir", required=True, help="Directory for analysis outputs.")
    parser.add_argument("--target-dm", default=None, help="Specific downstream service hash to analyze.")
    parser.add_argument("--top-limit", type=int, default=200, help="How many top downstreams to export.")
    parser.add_argument(
        "--bin-sizes-ms",
        default="1,10,100,1000",
        help="Comma-separated burstiness bin sizes in milliseconds.",
    )
    args = parser.parse_args()

    ensure_dir(args.output_dir)
    ensure_dir(os.path.join(os.getcwd(), "tmp", "mpl"))
    bin_sizes_ms = [int(part) for part in args.bin_sizes_ms.split(",") if part.strip()]

    downstream_stats, total_rows = summarize_downstreams(args.inputs)
    rows = write_top_downstreams(downstream_stats, os.path.join(args.output_dir, "top_downstreams.csv"), args.top_limit)
    plot_global_top_downstreams(rows, os.path.join(args.output_dir, "top_downstreams.png"))

    if not rows:
        raise SystemExit("No valid downstream rows found.")

    reason = "user-specified downstream"
    target_dm = args.target_dm
    if not target_dm:
        target_dm, reason = choose_target_downstream(rows)

    with open(os.path.join(args.output_dir, "selection.json"), "w") as fh:
        json.dump(
            {
                "inputs": args.inputs,
                "total_rows": total_rows,
                "selected_dm": target_dm,
                "selection_reason": reason,
            },
            fh,
            indent=2,
            sort_keys=True,
        )

    summary = analyze_target(args.inputs, target_dm, args.output_dir, bin_sizes_ms)
    print(json.dumps({"selected_dm": target_dm, "selection_reason": reason, **summary}, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
