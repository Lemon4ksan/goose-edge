#!/usr/bin/env python3
"""Host runner for the goose-edge vs 4-vendor Docker benchmark suite.

Builds the Linux Docker image (optionally injecting a local goose-wing checkout),
runs the pinned benchmark suite, and generates RESULTS.md + SVG charts.
"""
import argparse
import html
import io
import json
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent.parent
DEFAULT_OUT_DIR = SCRIPT_DIR / "results"
IMAGE_TAG = "goose-edge-bench:latest"

PROXY_ORDER = ["goose-edge", "nginx", "haproxy", "envoy", "caddy"]
PROXY_LABELS = {
    "goose-edge": "goose-edge",
    "nginx": "nginx",
    "haproxy": "HAProxy",
    "envoy": "Envoy",
    "caddy": "Caddy",
}
PROXY_COLORS = {
    "goose-edge": "#10b981",
    "nginx": "#3b82f6",
    "haproxy": "#6366f1",
    "envoy": "#8b5cf6",
    "caddy": "#f59e0b",
}


def git_short_rev(repo: Path) -> str:
    try:
        out = subprocess.check_output(
            ["git", "-C", str(repo), "rev-parse", "--short", "HEAD"],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
        return out
    except Exception:
        return "unknown"


def stage_wing_minimal(wing_dir: Path, dst_dir: Path, wing_ref: str | None = None) -> None:
    """Copy only goose-wing sources needed for compilation (excludes .git/.lit/tests)."""
    skip_dirs = {
        ".git", ".lit", ".agents", ".gemini", ".github", ".githooks",
        "build", "bin", "scratch", "vendor", "reports", "scripts",
        "tools", "bench", "cli", "tests", "examples", "docs", "crashes",
    }
    if wing_ref:
        raw_tar = subprocess.check_output(
            ["git", "-C", str(wing_dir), "archive", "--format=tar", wing_ref]
        )
        with tarfile.open(fileobj=io.BytesIO(raw_tar), mode="r:") as tf:
            for member in tf.getmembers():
                parts = Path(member.name).parts
                if not parts or parts[0] in skip_dirs:
                    continue
                if member.name.endswith((".o", ".obj", ".exe")):
                    continue
                tf.extract(member, path=dst_dir, filter="data")
        return
    for item in wing_dir.iterdir():
        if item.name in skip_dirs:
            continue
        target = dst_dir / item.name
        if item.is_dir():
            shutil.copytree(item, target, ignore=shutil.ignore_patterns("*.o", "*.obj", "*.exe"))
        elif item.is_file():
            shutil.copy2(item, target)


def docker_base(context: str | None) -> list[str]:
    cmd = ["docker"]
    if context:
        cmd += ["--context", context]
    return cmd


def build_image(
    context: str | None,
    wing_dir: Path | None,
    no_cache: bool,
    wing_ref: str | None = None,
) -> None:
    cmd = docker_base(context) + [
        "build",
        "-f", str(SCRIPT_DIR / "Dockerfile"),
        "-t", IMAGE_TAG,
    ]
    if no_cache:
        cmd.append("--no-cache")

    tmp_ctx = None
    try:
        if wing_dir and (wing_dir / "wing.goose").exists():
            tmp_ctx = Path(tempfile.mkdtemp(prefix="wing_stage_"))
            stage_wing_minimal(wing_dir, tmp_ctx, wing_ref=wing_ref)
            cmd += ["--build-context", f"wing={tmp_ctx}"]
        cmd.append(str(REPO_ROOT))
        print("Running:", " ".join(cmd), flush=True)
        subprocess.run(cmd, check=True)
    finally:
        if tmp_ctx and tmp_ctx.exists():
            shutil.rmtree(tmp_ctx, ignore_errors=True)


def run_benchmark(
    context: str | None,
    out_dir: Path,
    proxies: str,
    scenarios: str,
    warmup: int,
    duration: int,
    edge_version: str,
    raw_name: str,
) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    cmd = docker_base(context) + [
        "run", "--rm",
        "--ulimit", "nofile=65536:65536",
        "-e", f"GOOSE_EDGE_VERSION={edge_version}",
        "-v", f"{out_dir.resolve()}:/bench/out",
        IMAGE_TAG,
        "--proxies", proxies,
        "--scenarios", scenarios,
        "--warmup", str(warmup),
        "--duration", str(duration),
        "--output", f"/bench/out/{raw_name}",
    ]
    print("Running:", " ".join(cmd), flush=True)
    subprocess.run(cmd, check=True)
    return out_dir / raw_name


def render_bar_chart_svg(
    title: str,
    subtitle: str,
    groups: list[tuple[str, list[tuple[str, float, str]]]],
    unit: str,
    lower_is_better: bool = False,
) -> str:
    """Render a clean grouped horizontal bar chart as standalone SVG."""
    width = 900
    left_pad = 155
    right_pad = 120
    bar_h = 20
    bar_gap = 6
    group_gap = 28
    top_pad = 78

    total_h = top_pad + 36
    for _, items in groups:
        total_h += 24 + len(items) * (bar_h + bar_gap) + group_gap

    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{total_h}" viewBox="0 0 {width} {total_h}">',
        "<style>",
        "  .bg { fill: #0f172a; }",
        "  .title { fill: #f8fafc; font: 700 18px ui-sans-serif, system-ui, -apple-system, sans-serif; }",
        "  .sub { fill: #94a3b8; font: 400 12px ui-sans-serif, system-ui, -apple-system, sans-serif; }",
        "  .grp { fill: #e2e8f0; font: 600 13px ui-sans-serif, system-ui, -apple-system, sans-serif; }",
        "  .lbl { fill: #cbd5e1; font: 500 12px ui-monospace, SFMono-Regular, Menlo, monospace; }",
        "  .val { fill: #f8fafc; font: 600 12px ui-monospace, SFMono-Regular, Menlo, monospace; }",
        "  .track { fill: #1e293b; }",
        "</style>",
        f'<rect class="bg" x="0" y="0" width="{width}" height="{total_h}" rx="10"/>',
        f'<text class="title" x="24" y="34">{html.escape(title)}</text>',
        f'<text class="sub" x="24" y="54">{html.escape(subtitle)}</text>',
    ]

    chart_w = width - left_pad - right_pad
    y = top_pad
    for gname, items in groups:
        lines.append(f'<text class="grp" x="24" y="{y + 14}">{html.escape(gname)}</text>')
        y += 24
        max_v = max((v for _, v, _ in items if v > 0), default=1.0)
        for label, val, color in items:
            w = max(2.0, (val / max_v) * chart_w) if val > 0 else 0.0
            lines.append(f'<rect class="track" x="{left_pad}" y="{y}" width="{chart_w}" height="{bar_h}" rx="4"/>')
            if w > 0:
                lines.append(f'<rect fill="{color}" x="{left_pad}" y="{y}" width="{w:.1f}" height="{bar_h}" rx="4"/>')
            lines.append(f'<text class="lbl" x="{left_pad - 10}" y="{y + 14}" text-anchor="end">{html.escape(label)}</text>')
            if unit == "req/s":
                vtxt = f"{val:,.0f} req/s" if val > 0 else "N/A"
            elif unit == "ms":
                vtxt = f"{val:.2f} ms" if val > 0 else "N/A"
            else:
                vtxt = f"{val:.1f} MB" if val > 0 else "N/A"
            lines.append(f'<text class="val" x="{left_pad + chart_w + 10}" y="{y + 14}">{html.escape(vtxt)}</text>')
            y += bar_h + bar_gap
        y += group_gap - bar_gap

    note = "Lower is better" if lower_is_better else "Higher is better"
    lines.append(f'<text class="sub" x="{width - 24}" y="{total_h - 14}" text-anchor="end">{note}</text>')
    lines.append("</svg>")
    return "\n".join(lines) + "\n"


def generate_reports(raw_path: Path, out_dir: Path, baseline_path: Path | None = None) -> None:
    data = json.loads(raw_path.read_text(encoding="utf-8"))
    meta = data["meta"]
    proxies_data = data["proxies"]
    present = [p for p in PROXY_ORDER if p in proxies_data]

    def get_metric(p: str, scen: str, field: str) -> float:
        d = proxies_data.get(p, {}).get(scen)
        if isinstance(d, dict) and field in d and isinstance(d[field], (int, float)):
            return float(d[field])
        return 0.0

    # Chart 1: Throughput (RPS)
    rps_scenarios = [
        ("s1a", "S1a: HTTP/1.1 64B (c=128)"),
        ("s1b", "S1b: HTTP/1.1 1KB JSON (c=256)"),
        ("s2", "S2: HTTPS TLS 1.3 HTTP/1.1 1KB (c=128)"),
        ("s3", "S3: HTTPS TLS 1.3 HTTP/2 1KB (c=64, m=32)"),
        ("s5", "S5: 64-Route Prefix Strip HTTP/1.1 1KB (c=128)"),
    ]
    rps_groups = []
    for sk, label in rps_scenarios:
        if any(get_metric(p, sk, "rps") > 0 for p in present):
            rps_groups.append((
                label,
                [(PROXY_LABELS[p], get_metric(p, sk, "rps"), PROXY_COLORS[p]) for p in present],
            ))
    if rps_groups:
        svg_rps = render_bar_chart_svg(
            "Throughput Comparison (Requests / sec)",
            f"4 workers pinned to CPUs {meta['pinning']['proxy']} | {meta['cpu_model']} | {meta['duration_s']}s per run",
            rps_groups,
            unit="req/s",
            lower_is_better=False,
        )
        (out_dir / "chart_rps.svg").write_text(svg_rps, encoding="utf-8")

    # Chart 2: Tail Latency (p99 ms for H1/TLS/Routes)
    lat_scenarios = [
        ("s1a", "S1a: HTTP/1.1 64B p99 Latency (c=128)"),
        ("s1b", "S1b: HTTP/1.1 1KB p99 Latency (c=256)"),
        ("s2", "S2: HTTPS TLS 1.3 H1 p99 Latency (c=128)"),
        ("s5", "S5: 64-Route Strip p99 Latency (c=128)"),
    ]
    lat_groups = []
    for sk, label in lat_scenarios:
        if any(get_metric(p, sk, "p99_ms") > 0 for p in present):
            lat_groups.append((
                label,
                [(PROXY_LABELS[p], get_metric(p, sk, "p99_ms"), PROXY_COLORS[p]) for p in present],
            ))
    if lat_groups:
        svg_lat = render_bar_chart_svg(
            "Tail Latency Comparison (p99 ms)",
            f"4 workers pinned to CPUs {meta['pinning']['proxy']} | {meta['cpu_model']}",
            lat_groups,
            unit="ms",
            lower_is_better=True,
        )
        (out_dir / "chart_p99.svg").write_text(svg_lat, encoding="utf-8")

    # Chart 3: Memory Footprint (Idle + 2000 Keep-Alive Conns RSS)
    rss_groups = []
    if any((proxies_data.get(p, {}).get("s6_idle_rss_mb") or 0) > 0 for p in present):
        rss_groups.append((
            "Idle RSS (4 workers, total process tree)",
            [(PROXY_LABELS[p], float(proxies_data.get(p, {}).get("s6_idle_rss_mb") or 0.0), PROXY_COLORS[p]) for p in present],
        ))
    if any(isinstance(proxies_data.get(p, {}).get("s6_2k_conns"), dict) for p in present):
        rss_groups.append((
            "2,000 Idle Keep-Alive Connections RSS",
            [(PROXY_LABELS[p], float((proxies_data.get(p, {}).get("s6_2k_conns") or {}).get("rss_mb", 0.0)), PROXY_COLORS[p]) for p in present],
        ))
    if rss_groups:
        svg_rss = render_bar_chart_svg(
            "Memory Footprint Comparison (VmRSS MB)",
            "Total process-tree VmRSS summed across master and all 4 workers",
            rss_groups,
            unit="MB",
            lower_is_better=True,
        )
        (out_dir / "chart_rss.svg").write_text(svg_rss, encoding="utf-8")

    # Markdown report (RESULTS.md)
    md = [
        "# goose-edge vs nginx, HAProxy, Envoy, Caddy",
        "",
        "Reproducible Linux container benchmark comparing `goose-edge` against four",
        "production reverse proxies under identical worker count, CPU pinning, origin",
        "server, TLS 1.3 certificate, and keep-alive settings.",
        "",
        "## Test environment",
        "",
        f"- **Timestamp (UTC)**: `{meta['timestamp_utc']}`",
        f"- **CPU**: `{meta['cpu_model']}` ({meta['cpu_count']} logical cores)",
        f"- **Kernel**: `Linux {meta['kernel']}`",
        f"- **CPU pinning**: upstream `CPUs {meta['pinning']['upstream']}` (2 threads), proxy `CPUs {meta['pinning']['proxy']}` ({meta['workers']} workers), loadgen `CPUs {meta['pinning']['loadgen']}` (4 threads)",
        f"- **Run timing**: `{meta['warmup_s']}s` warmup + `{meta['duration_s']}s` measured per scenario",
        "- **Access logging**: disabled (`error`-only) on all 5 proxies",
        "- **Upstream**: shared multi-threaded C `epoll` + `SO_REUSEPORT` HTTP/1.1 keep-alive origin",
        "- **TLS**: shared ECDSA P-256 certificate, TLS 1.3, ALPN `h2, http/1.1`",
        "- **2,000 idle conns RSS**: measured on a clean idle proxy instance before throughput runs",
        "- **Load generator clock**: `wrk` runs with `wrk_monotonic_gtod.so` (`CLOCK_MONOTONIC` shim, applied to `wrk` only)",
        "",
        "### Software versions",
        "",
        "| Component | Version |",
        "| :--- | :--- |",
    ]
    for k, v in meta.get("versions", {}).items():
        md.append(f"| `{k}` | `{v}` |")

    md += [
        "",
        "## Throughput (requests/sec)",
        "",
        "![Throughput comparison](chart_rps.svg)",
        "",
        "| Proxy | S1a H1 64B (c=128) | S1b H1 1KB (c=256) | S2 TLS 1.3 H1 (c=128) | S3 TLS 1.3 H2 (c=64,m=32) | S5 64-Route Strip (c=128) | Errors |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for p in present:
        row_errs = 0
        cells = []
        for sk in ("s1a", "s1b", "s2", "s3", "s5"):
            d = proxies_data.get(p, {}).get(sk)
            if isinstance(d, dict) and "rps" in d:
                cells.append(f"{d['rps']:,.0f}")
                row_errs += int(d.get("err_total", 0))
            elif isinstance(d, dict) and "error" in d:
                cells.append("ERR")
            else:
                cells.append("-")
        name_fmt = f"**{PROXY_LABELS[p]}**" if p == "goose-edge" else PROXY_LABELS[p]
        md.append(f"| {name_fmt} | {' | '.join(cells)} | {row_errs} |")

    md += [
        "",
        "## Latency (ms)",
        "",
        "![Tail latency comparison](chart_p99.svg)",
        "",
        "| Proxy | S1a p50 / p99 | S1b p50 / p99 | S2 TLS p50 / p99 | S3 H2 mean / max | S5 64-Route p50 / p99 |",
        "| :--- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for p in present:
        def fmt_wrk_lat(sk: str) -> str:
            d = proxies_data.get(p, {}).get(sk)
            if isinstance(d, dict) and "p50_ms" in d:
                return f"{d['p50_ms']:.2f} / {d['p99_ms']:.2f}"
            return "-"

        d3 = proxies_data.get(p, {}).get("s3")
        s3_lat = f"{d3['mean_ms']:.2f} / {d3['max_ms']:.2f}" if isinstance(d3, dict) and "mean_ms" in d3 else "-"
        name_fmt = f"**{PROXY_LABELS[p]}**" if p == "goose-edge" else PROXY_LABELS[p]
        md.append(
            f"| {name_fmt} | {fmt_wrk_lat('s1a')} | {fmt_wrk_lat('s1b')} | "
            f"{fmt_wrk_lat('s2')} | {s3_lat} | {fmt_wrk_lat('s5')} |"
        )

    md += [
        "",
        "## Startup time and memory footprint",
        "",
        "![Memory footprint comparison](chart_rss.svg)",
        "",
        "| Proxy | Cold start (ms) | Idle RSS (MB) | Peak RSS under load (MB) | 2,000 idle conns RSS (MB) |",
        "| :--- | ---: | ---: | ---: | ---: |",
    ]
    for p in present:
        r = proxies_data.get(p, {})
        st = f"{r['s6_startup_ms']:.1f}" if r.get("s6_startup_ms") is not None else "-"
        idle = f"{r['s6_idle_rss_mb']:.1f}" if r.get("s6_idle_rss_mb") is not None else "-"
        peaks = [
            float(r[k]["peak_rss_mb"])
            for k in ("s1a", "s1b", "s2", "s3", "s5")
            if isinstance(r.get(k), dict) and "peak_rss_mb" in r[k]
        ]
        peak_s = f"{max(peaks):.1f}" if peaks else "-"
        c2 = r.get("s6_2k_conns")
        c2_s = f"{c2['rss_mb']:.1f} ({c2['held']}/{c2['target']})" if isinstance(c2, dict) else "-"
        name_fmt = f"**{PROXY_LABELS[p]}**" if p == "goose-edge" else PROXY_LABELS[p]
        md.append(f"| {name_fmt} | {st} | {idle} | {peak_s} | {c2_s} |")

    # Optional Before vs After goose-edge optimization delta
    if baseline_path and baseline_path.exists():
        base = json.loads(baseline_path.read_text(encoding="utf-8"))
        b_ge = base.get("proxies", {}).get("goose-edge", {})
        c_ge = proxies_data.get("goose-edge", {})
        if b_ge and c_ge:
            md += [
                "",
                "## goose-edge optimization delta (baseline vs current)",
                "",
                "| Scenario | Baseline RPS | Optimized RPS | Speedup | Baseline p99 (ms) | Optimized p99 (ms) |",
                "| :--- | ---: | ---: | ---: | ---: | ---: |",
            ]
            for sk, label in rps_scenarios:
                bd = b_ge.get(sk)
                cd = c_ge.get(sk)
                if isinstance(bd, dict) and isinstance(cd, dict) and "rps" in bd and "rps" in cd:
                    br = bd["rps"]
                    cr = cd["rps"]
                    sp = f"{cr / br:.2f}x" if br > 0 else ("fixed" if cr > 0 else "-")
                    bl = (
                        f"{bd['p99_ms']:.2f}"
                        if "p99_ms" in bd and bd["p99_ms"] > 0
                        else (f"{bd['mean_ms']:.2f} (mean)" if "mean_ms" in bd and bd["mean_ms"] > 0 else "-")
                    )
                    cl = (
                        f"{cd['p99_ms']:.2f}"
                        if "p99_ms" in cd and cd["p99_ms"] > 0
                        else (f"{cd['mean_ms']:.2f} (mean)" if "mean_ms" in cd and cd["mean_ms"] > 0 else "-")
                    )
                    md.append(f"| {label} | {br:,.0f} | {cr:,.0f} | **{sp}** | {bl} | {cl} |")

    md += [
        "",
        "## Reproduction",
        "",
        "```bash",
        "python3 bench/vs-vendors/run.py --duration 15 --warmup 3",
        "```",
        "",
    ]
    (out_dir / "RESULTS.md").write_text("\n".join(md), encoding="utf-8")
    print(f"Generated {out_dir / 'RESULTS.md'} and SVG charts.", flush=True)


def main() -> int:
    ap = argparse.ArgumentParser(description="Build and run goose-edge vs 4-vendor Docker benchmarks.")
    ap.add_argument("--context", default=None, help="Docker context (e.g. desktop-linux)")
    ap.add_argument("--wing-dir", default=None, help="Optional local goose-wing checkout path")
    ap.add_argument("--wing-ref", default=None, help="Optional git ref to archive from --wing-dir")
    ap.add_argument("--proxies", default=",".join(PROXY_ORDER))
    ap.add_argument("--scenarios", default="s1a,s1b,s2,s3,s5,s6")
    ap.add_argument("--warmup", type=int, default=3)
    ap.add_argument("--duration", type=int, default=10)
    ap.add_argument("--out-dir", default=str(DEFAULT_OUT_DIR))
    ap.add_argument("--raw-name", default="raw.json")
    ap.add_argument("--baseline", default=None, help="Optional baseline JSON path for delta table")
    ap.add_argument("--skip-build", action="store_true")
    ap.add_argument("--no-cache", action="store_true")
    ap.add_argument("--report-only", action="store_true")
    args = ap.parse_args()

    out_dir = Path(args.out_dir)
    raw_path = out_dir / args.raw_name
    baseline_path = Path(args.baseline) if args.baseline else None

    if args.report_only:
        generate_reports(raw_path, out_dir, baseline_path)
        return 0

    wing_dir = Path(args.wing_dir) if args.wing_dir else None
    if wing_dir is None:
        sibling_wing = REPO_ROOT.parent / "goose-wing"
        if (sibling_wing / "wing.goose").exists():
            wing_dir = sibling_wing

    edge_rev = git_short_rev(REPO_ROOT)
    wing_rev = git_short_rev(wing_dir) if wing_dir else "v0.2.0"
    edge_version = f"goose-edge {edge_rev} (goose-wing {wing_rev})"

    if not args.skip_build:
        build_image(args.context, wing_dir, args.no_cache, wing_ref=args.wing_ref)

    run_benchmark(
        args.context,
        out_dir,
        args.proxies,
        args.scenarios,
        args.warmup,
        args.duration,
        edge_version,
        args.raw_name,
    )
    generate_reports(raw_path, out_dir, baseline_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
