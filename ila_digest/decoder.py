"""Vivado ILA CSV parser and AXI4-Stream protocol/stall analyzer."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

from . import SCHEMA_VERSION


def _find_col(headers: list[str], explicit: str | None, keyword: str) -> str | None:
    if explicit:
        for h in headers:
            if h.strip() == explicit or explicit.lower() in h.lower():
                return h
        raise ValueError(f"Column matching {explicit!r} not found in headers: {headers}")
    for h in headers:
        if keyword in h.lower():
            return h
    return None


def _as_bit(val: str) -> int:
    s = val.strip().lower()
    if s in ("1", "true", "high", "0x1", "1'b1"):
        return 1
    if s in ("0", "false", "low", "0x0", "1'b0", ""):
        return 0
    try:
        return 1 if int(s, 0) != 0 else 0
    except ValueError:
        return 0


def analyze_ila_csv(
    csv_path: Path,
    *,
    tvalid_col: str | None = None,
    tready_col: str | None = None,
    tlast_col: str | None = None,
    tdata_col: str | None = None,
    max_stall_cycles: int = 8,
) -> dict[str, Any]:
    if not csv_path.exists():
        raise ValueError(f"ILA CSV not found: {csv_path}")

    # Vivado ILA CSVs sometimes have a second Radix header row ("Radix - UNSIGNED")
    raw_lines = csv_path.read_text(encoding="utf-8", errors="replace").splitlines()
    if not raw_lines:
        raise ValueError("ILA CSV is empty")
    reader = csv.DictReader(raw_lines)
    headers = [h for h in (reader.fieldnames or []) if h]
    tv_col = _find_col(headers, tvalid_col, "tvalid")
    tr_col = _find_col(headers, tready_col, "tready")
    tl_col = _find_col(headers, tlast_col, "tlast")
    td_col = _find_col(headers, tdata_col, "tdata")

    if tv_col is None or tr_col is None:
        raise ValueError(f"Could not locate tvalid/tready columns in {headers}")

    samples = 0
    beats = 0
    packets = 0
    idle_cycles = 0
    stall_cycles = 0
    cur_stall = 0
    max_stall_seen = 0
    max_stall_start = -1
    cur_stall_start = 0
    tvalid_drops = 0
    prev_wait = False
    prev_data = None
    data_changes_while_stalled = 0
    in_packet = False
    findings: list[dict[str, str]] = []

    for row in reader:
        first_val = str(next(iter(row.values()), "")).strip().lower()
        if first_val.startswith("radix") or first_val.startswith("#"):
            continue
        tv = _as_bit(str(row.get(tv_col, "0")))
        tr = _as_bit(str(row.get(tr_col, "0")))
        tl = _as_bit(str(row.get(tl_col, "0"))) if tl_col else 0
        td = str(row.get(td_col, "")).strip() if td_col else ""

        if prev_wait and tv == 0:
            tvalid_drops += 1
            findings.append(
                {
                    "severity": "ERROR",
                    "code": "ILA_TVALID_DROP",
                    "message": f"AXI4-Stream violation at sample {samples}: tvalid dropped before tready handshake.",
                    "location": f"sample:{samples}",
                }
            )
        if prev_wait and tv == 1 and td_col and prev_data is not None and td != prev_data:
            data_changes_while_stalled += 1
            findings.append(
                {
                    "severity": "ERROR",
                    "code": "ILA_TDATA_MUTATED",
                    "message": f"AXI4-Stream violation at sample {samples}: tdata changed while stalled ({prev_data} -> {td}).",
                    "location": f"sample:{samples}",
                }
            )

        if tv == 1 and tr == 1:
            beats += 1
            in_packet = True
            cur_stall = 0
            if tl == 1:
                packets += 1
                in_packet = False
            prev_wait = False
        elif tv == 1 and tr == 0:
            stall_cycles += 1
            if cur_stall == 0:
                cur_stall_start = samples
            cur_stall += 1
            if cur_stall > max_stall_seen:
                max_stall_seen = cur_stall
                max_stall_start = cur_stall_start
            prev_wait = True
        else:
            idle_cycles += 1
            cur_stall = 0
            prev_wait = False

        prev_data = td if td_col else None
        samples += 1

    if max_stall_seen >= max_stall_cycles:
        findings.append(
            {
                "severity": "WARNING",
                "code": "ILA_BACKPRESSURE_STALL",
                "message": f"Sustained backpressure stall of {max_stall_seen} cycles starting at sample {max_stall_start} (>= {max_stall_cycles}).",
                "location": f"sample:{max_stall_start}",
            }
        )
    if tl_col and in_packet and beats > 0:
        findings.append(
            {
                "severity": "WARNING",
                "code": "ILA_MISSING_TLAST",
                "message": "Capture ended mid-packet without observing tlast=1.",
                "location": f"sample:{samples-1}",
            }
        )

    eff_pct = round((beats / samples) * 100.0, 2) if samples > 0 else 0.0
    has_err = any(f["severity"] == "ERROR" for f in findings)
    has_warn = any(f["severity"] == "WARNING" for f in findings)
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": "ila-digest",
        "command": "decode",
        "status": "fail" if has_err else ("warn" if has_warn else "pass"),
        "target": "axi4-stream",
        "inputs": {"csv": csv_path.as_posix(), "tvalid": tv_col, "tready": tr_col, "tlast": tl_col, "tdata": td_col, "max_stall_cycles": max_stall_cycles},
        "metrics": {
            "samples": samples,
            "beats": beats,
            "packets": packets,
            "idle_cycles": idle_cycles,
            "stall_cycles": stall_cycles,
            "max_stall_streak": max_stall_seen,
            "max_stall_start": max_stall_start,
            "stream_util_pct": eff_pct,
            "tvalid_drops": tvalid_drops,
            "tdata_mutated": data_changes_while_stalled,
            "ended_mid_packet": bool(tl_col and in_packet and beats > 0),
        },
        "findings": findings,
        "artifacts": [],
    }
