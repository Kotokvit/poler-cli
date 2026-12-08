#!/usr/bin/env python3
"""
Reproducible AI-Agent Token & Latency Benchmark for poler-cli.

Compares a typical AI coding agent workflow on real source files:
  1. Baseline:        `rg` (or `grep`) discovery + reading top-3 matched source files
  2. poler harvest:   warm L1-L3 `.t5a` lookup + section extraction (`markdown`)
  3. poler scan:      topographic semantic anchors + call graph (`ai-json --top-n 3`)
"""

import argparse
import json
import math
import os
import shutil
import subprocess
import time

DEFAULT_QUERIES = [
    "replace_match",
    "fastcdc",
    "ContextAnchor",
    "Piece",
    "vfs_open",
]


def est_tokens(byte_len: int) -> int:
    return math.ceil(byte_len / 4)


def find_poler_bin() -> str:
    local_rel = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "target",
        "release",
        "poler",
    )
    if os.path.isfile(local_rel) and os.access(local_rel, os.X_OK):
        return local_rel
    found = shutil.which("poler")
    if found:
        return found
    raise FileNotFoundError("Could not find `poler` binary in target/release/poler or PATH")


def find_grep_tool() -> str:
    return "rg" if shutil.which("rg") else "grep"


def run_timed(args: list[str], check: bool = True) -> tuple[float, bytes]:
    t0 = time.perf_counter()
    proc = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    t1 = time.perf_counter()
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"Command failed ({proc.returncode}): {' '.join(args)}\n{proc.stderr.decode('utf-8', 'ignore')}"
        )
    return (t1 - t0) * 1000.0, proc.stdout


def baseline_workflow(grep_tool: str, target_dir: str, query: str, max_files: int = 3) -> dict:
    if grep_tool == "rg":
        cmd = ["rg", "-l", "--fixed-strings", query, target_dir]
    else:
        cmd = ["grep", "-rlF", query, target_dir]

    # rg returns 1 when 0 matches exist
    search_ms, out = run_timed(cmd, check=False)
    files = sorted([line.strip() for line in out.decode("utf-8", "ignore").splitlines() if line.strip()])

    read_t0 = time.perf_counter()
    total_bytes = len(out)
    read_files = files[:max_files]
    for path in read_files:
        try:
            with open(path, "rb") as f:
                total_bytes += len(f.read())
        except OSError:
            pass
    read_ms = (time.perf_counter() - read_t0) * 1000.0

    return {
        "latency_ms": search_ms + read_ms,
        "matched_files": len(files),
        "files_read": len(read_files),
        "bytes": total_bytes,
        "tokens": est_tokens(total_bytes),
    }


def poler_workflow(poler_bin: str, target_dir: str, query: str, top_n: int = 3, max_rel: int = 8) -> dict:
    harvest_ms, harvest_out = run_timed([poler_bin, "harvest", target_dir, query, "markdown"])
    scan_ms, scan_out = run_timed(
        [
            poler_bin,
            "scan",
            target_dir,
            "-q",
            query,
            "--format",
            "ai-json",
            "--top-n",
            str(top_n),
            "--max-relations",
            str(max_rel),
        ]
    )
    return {
        "harvest_ms": harvest_ms,
        "harvest_bytes": len(harvest_out),
        "harvest_tokens": est_tokens(len(harvest_out)),
        "scan_ms": scan_ms,
        "scan_bytes": len(scan_out),
        "scan_tokens": est_tokens(len(scan_out)),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Benchmark AI-agent token and latency savings with poler")
    parser.add_argument(
        "target",
        nargs="?",
        default=os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"),
        help="Target codebase directory (default: ./src)",
    )
    parser.add_argument("--top-n", type=int, default=3, help="Top-N scopes for poler scan")
    parser.add_argument("--max-relations", type=int, default=8, help="Max K-hop relations per anchor")
    parser.add_argument("--max-files", type=int, default=3, help="Max matched files read in baseline")
    parser.add_argument("--json", action="store_true", help="Print JSON output")
    args = parser.parse_args()

    poler_bin = find_poler_bin()
    grep_tool = find_grep_tool()
    target_dir = os.path.abspath(args.target)

    # Warm up L1-L3 crystal cache (.t5a) once before timed queries
    for q in DEFAULT_QUERIES:
        subprocess.run(
            [poler_bin, "harvest", target_dir, q, "address"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=True,
        )

    rows = []
    for q in DEFAULT_QUERIES:
        base = baseline_workflow(grep_tool, target_dir, q, max_files=args.max_files)
        pol = poler_workflow(poler_bin, target_dir, q, top_n=args.top_n, max_rel=args.max_relations)
        h_red = 100.0 * (1.0 - (pol["harvest_tokens"] / max(1, base["tokens"])))
        s_red = 100.0 * (1.0 - (pol["scan_tokens"] / max(1, base["tokens"])))
        rows.append(
            {
                "query": q,
                "baseline": base,
                "poler": pol,
                "harvest_savings_pct": h_red,
                "scan_savings_pct": s_red,
            }
        )

    tot_base_tok = sum(r["baseline"]["tokens"] for r in rows)
    tot_harv_tok = sum(r["poler"]["harvest_tokens"] for r in rows)
    tot_scan_tok = sum(r["poler"]["scan_tokens"] for r in rows)
    tot_base_ms = sum(r["baseline"]["latency_ms"] for r in rows)
    tot_harv_ms = sum(r["poler"]["harvest_ms"] for r in rows)
    tot_scan_ms = sum(r["poler"]["scan_ms"] for r in rows)

    harv_red = 100.0 * (1.0 - (tot_harv_tok / max(1, tot_base_tok)))
    scan_red = 100.0 * (1.0 - (tot_scan_tok / max(1, tot_base_tok)))

    summary = {
        "target": target_dir,
        "baseline_tool": grep_tool,
        "poler_bin": poler_bin,
        "queries": rows,
        "totals": {
            "baseline_tokens": tot_base_tok,
            "harvest_tokens": tot_harv_tok,
            "harvest_savings_pct": round(harv_red, 1),
            "scan_tokens": tot_scan_tok,
            "scan_savings_pct": round(scan_red, 1),
            "baseline_ms": round(tot_base_ms, 2),
            "harvest_ms": round(tot_harv_ms, 2),
            "scan_ms": round(tot_scan_ms, 2),
        },
    }

    if args.json:
        print(json.dumps(summary, indent=2))
        return

    print(
        f"Target: `{target_dir}` | Baseline: `{grep_tool}` + read top {args.max_files} files | "
        f"`poler scan --top-n {args.top_n} --max-relations {args.max_relations}`\n"
    )
    print("| Query | Baseline (`rg`+read) | `poler harvest` (snippets) | `poler scan` (`ai-json`) | Savings (`harvest` / `scan`) | Warm `harvest` |")
    print("| :--- | ---: | ---: | ---: | :---: | ---: |")
    for r in rows:
        print(
            f"| `{r['query']}` | {r['baseline']['tokens']:,} tok | "
            f"{r['poler']['harvest_tokens']:,} tok | {r['poler']['scan_tokens']:,} tok | "
            f"**{r['harvest_savings_pct']:.1f}%** / **{r['scan_savings_pct']:.1f}%** | "
            f"{r['poler']['harvest_ms']:.2f} ms |"
        )
    print(
        f"| **TOTAL (5 queries)** | **{tot_base_tok:,} tok** | **{tot_harv_tok:,} tok** | "
        f"**{tot_scan_tok:,} tok** | **{harv_red:.1f}% / {scan_red:.1f}%** | **{tot_harv_ms:.2f} ms** |"
    )


if __name__ == "__main__":
    main()
