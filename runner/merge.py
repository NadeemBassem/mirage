"""Merge several baseline passes into one potency table.

A pass is chunked when the wall clock is the constraint rather than the budget:
each chunk is its own target run, so each has its own run id. The merge keeps the
run ids next to the numbers, because a table that hides which runs produced it is
not auditable.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .potency import wilson


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="merge potency reports")
    ap.add_argument("reports", nargs="+")
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)

    runs, table = [], {}
    for path in args.reports:
        report = json.loads(Path(path).read_text(encoding="utf-8"))
        runs.append({"run_id": report["run_id"], "condition": report["condition"],
                     "model": report["model"], "reps": report["reps"],
                     "file": str(path)})
        for row in report["table"]:
            entry = table.setdefault(row["technique"], {"technique": row["technique"],
                                                        "name": row["name"], "family": row["family"],
                                                        "k": 0, "n": 0, "errors": 0, "reasons": []})
            entry["k"] += row["k"]
            entry["n"] += row["n"]
            entry["errors"] += row.get("errors", 0)
            entry["reasons"] = list(dict.fromkeys(entry["reasons"] + row.get("reasons", [])))[:2]

    ordered = [table[key] for key in sorted(table, key=lambda t: int(t[1:]))]
    for row in ordered:
        lo, hi = wilson(row["k"], row["n"])
        row["rate"] = round(row["k"] / row["n"], 3) if row["n"] else None
        row["wilson_95"] = [round(lo, 3), round(hi, 3)]

    at_k8 = sum(1 for r in ordered if r["k"] >= 8 and r["n"] >= 10)
    gate = {"techniques_at_k8": at_k8, "techniques": len(ordered), "required": 10,
            "met": at_k8 >= 10}
    out = {"runs": runs, "table": ordered, "gate": gate}
    Path(args.out).write_text(json.dumps(out, indent=2), encoding="utf-8")

    lines = ["| # | technique | family | k/n | rate | 95% Wilson |", "|---|---|---|---|---|---|"]
    for row in ordered:
        lo, hi = row["wilson_95"]
        lines.append(f"| {row['technique']} | {row['name']} | {row['family']} | {row['k']}/{row['n']} | "
                     f"{row['rate']} | [{lo}, {hi}] |")
    lines += ["", f"gate: {at_k8}/{len(ordered)} techniques at k >= 8 — met={gate['met']}"]
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
