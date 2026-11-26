"""Rebuild the TShark export behind ransomware_dataset.csv and check it against the released CSV.

The original export command was not archived. The column names of the CSV are TShark field names
with the dots replaced by underscores, so the field list can be recovered from the header. This
script recovers it, runs an equivalent export on capture B and compares every column.

    python experiments/revision/regenerate_csv.py --pcap recursos/ransomware-3.pcap \
        --csv recursos/ransomware_dataset.csv.gz --work <scratch directory>

Outputs: experiments/revision/results/csv_regeneration_report.json and tshark_export_command.txt.
"""
from pathlib import Path
import argparse, json, subprocess
import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
OUT = HERE / "results"
ADDED = ["label", "timestamp_human", "type"]          # columns added after the export
SUFFIXED = "_1"                                        # second listing of a field in the header


def known_fields():
    out = subprocess.run(["tshark", "-G", "fields"], capture_output=True, text=True, encoding="utf-8", errors="replace").stdout
    return {line.split("\t")[2] for line in out.splitlines() if line.startswith("F\t")}


def to_field(column, fields):
    """TShark field whose name gives this column when its dots are replaced by underscores."""
    base = column[:-len(SUFFIXED)] if column.endswith(SUFFIXED) else column
    hits = sorted(f for f in fields if f.replace(".", "_") == base and f.split(".")[0] == base.split("_")[0])
    assert len(hits) == 1, (column, hits)
    return hits[0]


def norm(series):
    """Compare values as numbers when both sides are numeric, as lower-case text otherwise."""
    s = series.astype("string").str.strip().str.lower()
    s = s.replace({"true": "1", "false": "0", "": pd.NA})
    num = pd.to_numeric(s, errors="coerce")
    hexa = s.str.startswith("0x", na=False)
    return s, num.where(~hexa)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pcap", type=Path, required=True)
    ap.add_argument("--csv", type=Path, required=True)
    ap.add_argument("--work", type=Path, required=True)
    args = ap.parse_args()
    args.work.mkdir(parents=True, exist_ok=True)
    OUT.mkdir(exist_ok=True)
    ref = pd.read_csv(args.csv, low_memory=False)
    columns = [c for c in ref.columns if c not in ADDED]
    fields = known_fields()
    mapping = {c: to_field(c, fields) for c in columns}
    order = list(dict.fromkeys(mapping.values()))       # each field once, in the order of the CSV
    command = ["tshark", "-n", "-r", args.pcap.name, "-T", "fields", "-E", "header=y", "-E", "separator=,", "-E", "quote=d", "-E", "occurrence=f"]
    for f in order:
        command += ["-e", f]
    export = args.work / "regenerated.csv"
    with export.open("wb") as fh:
        subprocess.run([*command[:3], str(args.pcap), *command[4:]], stdout=fh, check=True)
    new = pd.read_csv(export, low_memory=False)
    assert len(new) == len(ref), (len(new), len(ref))
    report, exact, empty = [], 0, 0
    for c in columns:
        f = mapping[c]
        a_txt, a_num = norm(ref[c])
        b_txt, b_num = norm(new[f])
        if ref[c].notna().sum() == 0:
            twin = c + SUFFIXED
            report.append({"column": c, "field": f, "status": "empty in the CSV" + (f"; values are in {twin}" if twin in ref.columns else ""),
                           "populated_in_csv": 0, "populated_in_export": int(new[f].notna().sum())})
            empty += 1
            continue
        both_num = a_num.notna() & b_num.notna()
        same = (a_txt == b_txt).fillna(False) | (a_txt.isna() & b_txt.isna())
        same |= both_num & np.isclose(a_num.astype(float).fillna(0), b_num.astype(float).fillna(0), rtol=0, atol=1e-6)
        n = int(same.sum())
        exact += n == len(ref)
        report.append({"column": c, "field": f, "status": "identical" if n == len(ref) else "differs",
                       "populated_in_csv": int(ref[c].notna().sum()), "populated_in_export": int(new[f].notna().sum()),
                       "matching_rows": n, "different_rows": len(ref) - n})
    version = subprocess.run(["tshark", "--version"], capture_output=True, text=True).stdout.splitlines()[0]
    summary = {"tshark": version, "rows": len(ref), "exported_columns": len(columns), "distinct_fields": len(order),
               "identical_columns": int(exact), "empty_columns_in_csv": int(empty),
               "columns_with_differences": [r for r in report if r["status"] == "differs"],
               "columns_added_after_export": ADDED, "command": " ".join(command), "columns": report}
    (OUT / "csv_regeneration_report.json").write_text(json.dumps(summary, indent=1), encoding="utf-8")
    (OUT / "tshark_export_command.txt").write_text(" ".join(command) + "\n", encoding="utf-8")
    print(json.dumps({k: v for k, v in summary.items() if k != "columns"}, indent=1))


if __name__ == "__main__":
    main()
