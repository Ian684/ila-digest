"""CLI for ila-digest."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Sequence

from .decoder import analyze_ila_csv

VALID_FORMATS = ("text", "json", "md")


def _render(payload: dict[str, Any], fmt: str) -> str:
    if fmt == "json":
        return json.dumps(payload, indent=2)
    m = payload["metrics"]
    if fmt == "md":
        lines = [
            f"# ila-digest — `{payload['status'].upper()}`",
            "",
            f"- Samples: **{m['samples']}** · Beats: **{m['beats']}** · Packets: **{m['packets']}** · Utilization: **{m['stream_util_pct']}%**",
            f"- Stalls: **{m['stall_cycles']}** cycles (max streak **{m['max_stall_streak']}** @ sample {m['max_stall_start']})",
        ]
        for f in payload.get("findings", []):
            lines.append(f"- **[{f['severity']}]** `{f['code']}`: {f['message']}")
        return "\n".join(lines)
    lines = [
        f"ila-digest [AXI4-Stream] - Status: {payload['status'].upper()} | Samples: {m['samples']} | Beats: {m['beats']} ({m['stream_util_pct']}%) | Packets: {m['packets']}",
        f"  Idle: {m['idle_cycles']} | Stall: {m['stall_cycles']} (max streak={m['max_stall_streak']} @ {m['max_stall_start']}) | Drops: {m['tvalid_drops']} | Mutated: {m['tdata_mutated']}",
    ]
    for f in payload.get("findings", []):
        lines.append(f"  [{f['severity']}] {f['code']}: {f['message']}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="ila-digest", description="Decode Vivado ILA CSV captures for AXI4-Stream stalls & violations.")
    sub = p.add_subparsers(dest="command", required=True)
    pd = sub.add_parser("decode", help="Decode an ILA CSV capture file")
    pd.add_argument("csv", type=Path)
    pd.add_argument("--tvalid", default=None)
    pd.add_argument("--tready", default=None)
    pd.add_argument("--tlast", default=None)
    pd.add_argument("--tdata", default=None)
    pd.add_argument("--max-stall", type=int, default=8)
    pd.add_argument("--format", dest="fmt", choices=VALID_FORMATS, default="text")
    pd.add_argument("--strict", action="store_true")
    return p


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        res = analyze_ila_csv(
            args.csv,
            tvalid_col=args.tvalid,
            tready_col=args.tready,
            tlast_col=args.tlast,
            tdata_col=args.tdata,
            max_stall_cycles=args.max_stall,
        )
        print(_render(res, args.fmt))
        return 1 if (args.strict and res["status"] == "fail") else 0
    except (ValueError, KeyError, json.JSONDecodeError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
