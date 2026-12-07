#!/usr/bin/env python3
"""Host orchestrator for the goose-edge speedup Docker benchmark & probe suite."""
import argparse
import io
import json
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent.parent


def stage_wing_minimal(wing_dir: Path, dst_dir: Path) -> None:
    skip = {
        ".git", ".lit", ".agents", ".gemini", ".github", ".githooks",
        "build", "bin", "scratch", "vendor", "reports", "scripts",
        "tools", "bench", "cli", "tests", "examples", "docs", "crashes",
    }
    for item in wing_dir.iterdir():
        if item.name in skip:
            continue
        target = dst_dir / item.name
        if item.is_dir():
            shutil.copytree(item, target, ignore=shutil.ignore_patterns("*.o", "*.obj", "*.exe"))
        elif item.is_file():
            shutil.copy2(item, target)


def stage_edge_ref(repo_dir: Path, ref: str, dst_dir: Path) -> None:
    raw = subprocess.check_output(["git", "-C", str(repo_dir), "archive", "--format=tar", ref])
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tf:
        tf.extractall(path=dst_dir, filter="data")
    shutil.copytree(SCRIPT_DIR, dst_dir / "bench" / "speedup", dirs_exist_ok=True)


def docker_base(context: str | None) -> list[str]:
    return ["docker", "--context", context] if context else ["docker"]


def build_image(
    context: str | None,
    image_tag: str,
    wing_dir: Path | None,
    edge_ref: str | None,
    base_image: str,
    no_cache: bool,
) -> None:
    tmp_wing = None
    tmp_edge = None
    try:
        ctx_dir = REPO_ROOT
        if edge_ref:
            tmp_edge = Path(tempfile.mkdtemp(prefix="edge_ref_"))
            stage_edge_ref(REPO_ROOT, edge_ref, tmp_edge)
            ctx_dir = tmp_edge
        cmd = docker_base(context) + [
            "build", "-f", str(ctx_dir / "bench" / "speedup" / "Dockerfile"),
            "--build-arg", f"BASE_IMAGE={base_image}",
            "-t", image_tag,
        ]
        if no_cache:
            cmd.append("--no-cache")
        if wing_dir and (wing_dir / "wing.goose").exists():
            tmp_wing = Path(tempfile.mkdtemp(prefix="wing_speedup_"))
            stage_wing_minimal(wing_dir, tmp_wing)
            cmd += ["--build-context", f"wing={tmp_wing}"]
        cmd.append(str(ctx_dir))
        print("Running:", " ".join(cmd), flush=True)
        subprocess.run(cmd, check=True)
    finally:
        if tmp_wing and tmp_wing.exists():
            shutil.rmtree(tmp_wing, ignore_errors=True)
        if tmp_edge and tmp_edge.exists():
            shutil.rmtree(tmp_edge, ignore_errors=True)


def run_suite(
    context: str | None,
    image_tag: str,
    suites: str,
    vcpus: int,
    duration: int,
    mem: str,
    out_dir: Path,
    out_name: str,
    trace_caps: bool,
) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    cmd = docker_base(context) + [
        "run", "--rm",
        "--ulimit", "nofile=1048576:1048576",
    ]
    if mem:
        cmd += ["--memory", mem, "--memory-swap", mem]
    if trace_caps:
        cmd += ["--cap-add", "SYS_PTRACE", "--cap-add", "PERFMON", "--security-opt", "seccomp=unconfined"]
    cmd += [
        image_tag,
        "--suites", suites,
        "--vcpus", str(vcpus),
        "--duration", str(duration),
        "--output", "/tmp/speedup_raw.json",
    ]
    print("Running:", " ".join(cmd), flush=True)
    p = subprocess.run(cmd, capture_output=True, text=True, check=True)
    out_path = out_dir / out_name
    out_path.write_text(p.stdout, encoding="utf-8")
    print(f"Saved {out_path} ({len(p.stdout)} bytes)", flush=True)
    return out_path


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--context", default=None, help="Docker context (e.g. laptop or desktop-linux)")
    ap.add_argument("--image-tag", default="goose-edge-speedup:latest")
    ap.add_argument("--wing-dir", default="", help="Local goose-wing checkout path (omit or 'none' to fetch pinned release)")
    ap.add_argument("--edge-ref", default="", help="Optional git ref of goose-edge (e.g. HEAD for clean v0.2.0 baseline)")
    ap.add_argument("--base-image", default="ubuntu:24.04")
    ap.add_argument("--suites", default="s3,s1_ka1k,s1_30k,s1_https,s7_post,s4,s5,slow_body,early_resp,probes")
    ap.add_argument("--vcpus", type=int, default=2)
    ap.add_argument("--duration", type=int, default=10)
    ap.add_argument("--mem", default="", help="Optional container memory limit (e.g. 576m)")
    ap.add_argument("--out-dir", default=str(SCRIPT_DIR / "results"))
    ap.add_argument("--out-name", default="speedup_raw.json")
    ap.add_argument("--trace-caps", action="store_true", help="Add SYS_PTRACE/PERFMON for perf/strace")
    ap.add_argument("--build-only", action="store_true")
    ap.add_argument("--skip-build", action="store_true")
    ap.add_argument("--no-cache", action="store_true")
    args = ap.parse_args()

    wing_dir: Path | None = None
    if args.wing_dir == "none":
        wing_dir = None
    elif args.wing_dir:
        wing_dir = Path(args.wing_dir)
    elif not args.edge_ref:
        sibling = REPO_ROOT.parent / "goose-wing"
        if (sibling / "wing.goose").exists():
            wing_dir = sibling

    if not args.skip_build:
        build_image(args.context, args.image_tag, wing_dir, args.edge_ref or None, args.base_image, args.no_cache)
    if args.build_only:
        return 0
    run_suite(
        args.context, args.image_tag, args.suites, args.vcpus, args.duration,
        args.mem, Path(args.out_dir), args.out_name, args.trace_caps,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
