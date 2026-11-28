"""Second validation session (capture D, 27 November 2026): the fixed configuration applied once more.

This file is validation_session.py with three changes, fixed before any model output on this session was seen:

  * marks: the operator's file names every step ("Paso N: ...") and leaves the transitions unclassified. A two-second
    window is labelled 1 if its midpoint lies inside a step named "Ataque", 0 if it lies inside any other named step,
    and it is excluded if it lies in a "Transición sin clasificar" interval, before the first mark or after the last
    one, or if it contains a mark;
  * a step named "Ataque" during which no terminal sends any packet to the experimental service is not scored: its
    windows are excluded and reported separately (the acquisition analysis showed that the third marked interval has
    no such traffic);
  * the summary also reports the outcome of the head model per named step.

Models, features, seeds and thresholds are those of validation_session.py. The input is the view of capture D that the
capture filter of captures A-C keeps, written by unfiltered_session.py, so the acquisition is comparable with capture C.

Run from the repository root, after unfiltered_session.py (TShark is needed):

    python experiments/revision/validation_session_d.py --pcap <scratch dir>/raas_3_filtered_view.pcap \
        --marks recursos/sesion_2026-11-27_11-46.txt --date 2026-11-27 --utc-offset 1 --work <scratch dir>
"""
from pathlib import Path
import argparse, collections, datetime, json, math, re, struct, subprocess, sys
import numpy as np
import pandas as pd
from scipy.stats import beta

HERE = Path(__file__).resolve().parent
EXP = HERE.parent
ROOT = EXP.parent
sys.path.insert(0, str(EXP))
sys.path.insert(0, str(EXP / "pcap_analysis"))
from src.evaluation import metrics, model_pipeline  # noqa: E402
from src.data import temporal_split  # noqa: E402
from audit_pcaps import audit, packets  # noqa: E402
from decode_inner import decode  # noqa: E402
from evaluate_recovery import features, groups, label_intervals  # noqa: E402

P = EXP / "pcap_analysis" / "results"
OUT = HERE / "results"
CONFIG = json.loads((EXP / "config.json").read_text())
SEEDS = [42, 17, 73, 7, 101]
WIDTH = 2
S = {}
STEPS = []


def u16(b, o):
    return struct.unpack_from("!H", b, o)[0]


def mcc(tn, fp, fn, tp):
    den = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    return float((tp * tn - fp * fn) / den) if den else float("nan")


def cp(k, n, a=.05):
    """Clopper-Pearson interval."""
    if n == 0:
        return None
    lo = 0. if k == 0 else float(beta.ppf(a / 2, k, n - k + 1))
    hi = 1. if k == n else float(beta.ppf(1 - a / 2, k + 1, n - k))
    return [lo, hi]


def score(y, p):
    res, pred = metrics(np.asarray(y), np.asarray(p))
    tn, fp, fn, tp = (int(res[k]) for k in ("tn", "fp", "fn", "tp"))
    out = {"n": int(len(y)), "negatives": tn + fp, "positives": tp + fn, "tn": tn, "fp": fp, "fn": fn, "tp": tp,
           "balanced_accuracy": float(res["balanced_accuracy"]), "roc_auc": float(res["roc_auc"]),
           "sensitivity": tp / (tp + fn) if tp + fn else None, "sensitivity_ci95": cp(tp, tp + fn),
           "specificity": tn / (tn + fp) if tn + fp else None, "specificity_ci95": cp(tn, tn + fp),
           "mcc": mcc(tn, fp, fn, tp)}
    return out, pred


def block_bootstrap(y, pred, L, n=10000, seed=42):
    """Moving-block bootstrap of balanced accuracy over time-ordered windows (same method as for capture B)."""
    y, pred = np.asarray(y, int), np.asarray(pred, int)
    rng = np.random.default_rng(seed)
    starts = np.arange(0, len(y) - L + 1)
    nb = math.ceil(len(y) / L)
    vals = []
    for _ in range(n):
        ix = np.concatenate([np.arange(a, a + L) for a in rng.choice(starts, nb)])[:len(y)]
        yy, qq = y[ix], pred[ix]
        if yy.min() == yy.max():
            continue
        vals.append(((qq[yy == 1] == 1).mean() + (qq[yy == 0] == 0).mean()) / 2)
    return [float(x) for x in np.percentile(vals, [2.5, 97.5])]


def read_marks(path, date, offset_hours):
    """Operator marks: a step name ending in ':' followed by 'HH:MM:SS.ffffff - HH:MM:SS.ffffff' (local time)."""
    tz = datetime.timezone(datetime.timedelta(hours=offset_hours))
    y, mo, d = map(int, date.split("-"))

    def epoch_us(text):
        h, m, s = text.split(":")
        base = datetime.datetime(y, mo, d, int(h), int(m), 0, tzinfo=tz)
        return round((base.timestamp() + float(s)) * 1e6)

    spans, name, kind = [], None, None
    STEPS.clear()
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        line = line.strip()
        m = re.match(r"(\d\d:\d\d:\d\d\.\d+)\s*-\s*(\d\d:\d\d:\d\d\.\d+)", line)
        if m and name:
            step = {"name": name, "kind": kind, "start_us": epoch_us(m.group(1)), "stop_us": epoch_us(m.group(2))}
            STEPS.append(step)
            if kind == "attack":
                spans.append({"name": re.search(r"Ataque\s+(D\d+)", name).group(1), "start_us": step["start_us"], "stop_us": step["stop_us"]})
            continue
        if line.endswith(":") and not line.startswith("SYNCR"):
            name = line[:-1]
            kind = "unclassified" if name.startswith("Transici") else "attack" if "Ataque" in name else "legitimate"
    assert spans and all(s["stop_us"] > s["start_us"] for s in spans)
    return spans


def tshark_export(path, output, fields, tls_ports):
    """Same export as audit_pcaps.export; the only addition is decoding the given TCP ports as TLS."""
    command = ["tshark", "-n", "-2", "-r", str(path), "-o", "ip.defragment:TRUE", "-o", "tcp.desegment_tcp_streams:TRUE"]
    for port in tls_ports:
        command += ["-d", f"tcp.port=={port},tls"]
    command += ["-T", "fields", "-E", "header=y", "-E", "separator=,", "-E", "quote=d", "-E", "occurrence=a", "-E", "aggregator=|"]
    for field in fields:
        command.extend(["-e", field])
    with output.open("wb") as f:
        subprocess.run(command, stdout=f, stderr=subprocess.PIPE, check=True)
    return command


def service_rows(name, inner, decoded, positive_sni):
    """Copy of evaluate_recovery.service_rows with the positive server name as a parameter."""
    dec = decoded[["frame.number", "tcp.stream", "tls.handshake.extensions_server_name"]].copy()
    dec["tcp.stream"] = pd.to_numeric(dec["tcp.stream"], errors="coerce")
    j = inner.loc[inner.inner_protocol.eq(6)].merge(dec, left_on="frame_number", right_on="frame.number", validate="one_to_one")
    j = j.sort_values("frame_number")
    j["stream_id"] = j.groupby("flow_id")["tcp.stream"].transform(lambda x: x.ffill().bfill())
    j = j.loc[j.stream_id.notna()].copy()
    j["connection_id"] = name + ":" + j.stream_id.astype(int).astype(str)
    rows, annotations = [], []
    for cid, d in j.groupby("connection_id", sort=False):
        snis = sorted(set(str(v).lower().rstrip(".") for v in d["tls.handshake.extensions_server_name"].dropna()))
        is_good = len(snis) == 1
        label = int(snis == [positive_sni]) if is_good else -1
        up = d.loc[d.direction.eq(1)]
        annotations.append({"connection_id": cid, "capture": name, "sni": ";".join(snis), "service_label": label,
                            "status": "annotated" if is_good else "excluded_no_or_ambiguous_sni", "packets": len(d),
                            "ue_ip": d.ue_ip.iloc[0], "server_ip": up.inner_dst.iloc[0] if len(up) else "",
                            "server_port": int(up.destination_port.iloc[0]) if len(up) else -1,
                            "first_s": float(d.relative_s.min()), "last_s": float(d.relative_s.max()),
                            "up_bytes": int(up.inner_len_declared.sum()),
                            "down_bytes": int(d.loc[d.direction.eq(-1)].inner_len_declared.sum())})
        if not is_good:
            continue
        v = d.loc[d.epoch_us.le(d.epoch_us.iloc[0] + 10_000_000)].head(20)
        duration = max((v.epoch_us.iloc[-1] - v.epoch_us.iloc[0]) / 1e6, .001)
        record = {"connection_id": cid, "capture": name, "label": label, "row_id": len(rows), "packet_count": len(v), "observed_duration": duration}
        record.update(features(v, duration))
        rows.append(record)
    return pd.DataFrame(rows), pd.DataFrame(annotations), j


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pcap", type=Path, required=True)
    ap.add_argument("--marks", type=Path, required=True)
    ap.add_argument("--date", required=True, help="local date of the marks, YYYY-MM-DD")
    ap.add_argument("--utc-offset", type=float, default=1.0)
    ap.add_argument("--service-sni", default="raas.dnr-workbench.es")
    ap.add_argument("--benign-sni", default="5g.dnr-workbench.es")
    ap.add_argument("--tls-port", type=int, action="append", default=[5000])
    ap.add_argument("--work", type=Path, required=True)
    args = ap.parse_args()
    args.work.mkdir(parents=True, exist_ok=True)
    OUT.mkdir(exist_ok=True)
    name = args.pcap.stem

    # ------------------------------------------------------------------ 1. capture audit (same code as captures A and B)
    report = audit(args.pcap, args.work)
    bgf = pd.read_csv(args.work / f"{name}_byte_groups.csv.gz")
    sizes = bgf.byte_group.value_counts()
    t0 = int(bgf.epoch_us.iloc[0])
    t_end = int(bgf.epoch_us.iloc[-1])
    collapsed = args.work / f"{name}_byte_collapsed.pcap"
    decoded_csv = args.work / f"{name}_byte_collapsed_reassembled.csv"
    fields = json.loads((EXP / "pcap_analysis" / "fields.json").read_text())
    command = tshark_export(collapsed, decoded_csv, fields, args.tls_port)
    S["tshark_command"] = [collapsed.name if c == str(collapsed) else c for c in command]  # no local paths in the summary
    S["tshark_version"] = subprocess.run(["tshark", "--version"], capture_output=True, text=True).stdout.splitlines()[0]
    decoded = pd.read_csv(decoded_csv, low_memory=False)

    # ------------------------------------------------------------------ 2. inner headers with the bounded parser
    retained = bgf.loc[bgf.frame_number.eq(bgf.byte_group), "frame_number"].to_numpy()
    rows, errors, outer_class = [], collections.Counter(), {}
    for frame, us, data, wire in packets(collapsed):
        cls = "not_ipv4"
        if len(data) >= 36 and u16(data, 14) == 0x0800:
            frag = u16(data, 22)
            cls = "non_initial_fragment" if frag & 0x1fff else "first_fragment" if frag & 0x2000 else "unfragmented"
        outer_class[int(retained[frame - 1])] = cls
        try:
            parsed = decode(data)
        except ValueError as e:
            errors[str(e)] += 1
            continue
        if parsed is None:
            continue
        rec = parsed[0]
        rec.update({"frame_number": frame, "source_frame": int(retained[frame - 1]), "epoch_us": us, "relative_s": (us - t0) / 1e6})
        rows.append(rec)
    inner = pd.DataFrame(rows)
    inner.to_csv(OUT / f"{name}_inner_headers.csv.gz", index=False)
    bgf["outer_class"] = bgf.byte_group.map(outer_class)

    ref = decoded.set_index("frame.number")
    both = inner.loc[inner.frame_number.isin(ref.index[ref["gtp.teid"].notna()])]
    agree = disagree = 0
    for r in both.itertuples():
        o = ref.loc[r.frame_number]
        try:
            ok = (str(o["ip.src"]).split("|")[1] == r.inner_src and str(o["ip.dst"]).split("|")[1] == r.inner_dst
                  and int(str(o["ip.len"]).split("|")[1]) == r.inner_len_declared and int(str(o["gtp.teid"]).split("|")[0], 16) == r.gtp_teid)
        except (IndexError, ValueError):
            ok = False
        agree += ok
        disagree += not ok
    part = inner.loc[inner.outer_mf.eq(1)]
    S["capture"] = {
        **{k: report[k] for k in ("source", "sha256", "bytes", "packets", "duration_s", "truncated_frames", "sll_type_pairs")},
        "first_utc": datetime.datetime.fromtimestamp(t0 / 1e6, datetime.timezone.utc).isoformat(),
        "last_utc": datetime.datetime.fromtimestamp(t_end / 1e6, datetime.timezone.utc).isoformat(),
        "byte_identical_repeats_1ms": report["byte_identical_network_repeats_1ms"],
        "repeat_percent": 100 * report["byte_identical_network_repeats_1ms"] / report["packets"],
        "representatives": report["retained_network_observations"],
        "byte_group_sizes": {int(k): int(v) for k, v in sizes.value_counts().sort_index().items()},
        "outer_class_all_frames": bgf.outer_class.value_counts().to_dict(),
        "outer_class_representatives": bgf.loc[bgf.frame_number.eq(bgf.byte_group)].outer_class.value_counts().to_dict(),
        "first_fragment_percent_all_frames": float(100 * bgf.outer_class.eq("first_fragment").mean()),
        "gtp_inner_observations": int(len(inner)), "gtp_percent_of_representatives": 100 * len(inner) / report["retained_network_observations"],
        "partial_inner_with_complete_headers": int(len(part)), "parse_errors": dict(errors),
        "missing_tail_equals_inner_len_minus_1456": int((part.inner_missing_bytes == part.inner_len_declared - 1456).sum()),
        "partial_inner_len": {"min": int(part.inner_len_declared.min()), "max": int(part.inner_len_declared.max())} if len(part) else {},
        "complete_inner_len_max": int(inner.loc[inner.outer_mf.eq(0)].inner_len_declared.max()),
        "tshark_agreements_complete": int(agree), "tshark_disagreements": int(disagree),
        "ue_addresses": sorted(x for x in inner.ue_ip.unique() if x),
        "direction_vs_pdu_type": {f"{a}|{b}": int(c) for (a, b), c in inner.groupby(["direction", "pdu_type"], dropna=False).size().items()},
        "outer_endpoints": {f"{a}>{b}": int(c) for (a, b), c in inner.groupby(["outer_src", "outer_dst"]).size().items()},
        "packets_per_second_peak": int(bgf.groupby((bgf.epoch_us - t0) // 1_000_000).size().max()),
    }

    # ------------------------------------------------------------------ 3. operator marks
    spans = read_marks(args.marks, args.date, args.utc_offset)
    for s in spans:
        s["start_s"], s["stop_s"] = (s["start_us"] - t0) / 1e6, (s["stop_us"] - t0) / 1e6
    capture_end = (t_end - t0) / 1e6
    S["marks"] = [{"name": s["name"], "start_s": s["start_s"], "stop_s": s["stop_s"],
                   "stop_after_capture_end_s": max(0., s["stop_s"] - capture_end)} for s in spans]
    S["capture"]["execution_seconds_inside_capture"] = float(sum(min(s["stop_s"], capture_end) - s["start_s"] for s in spans))

    # ------------------------------------------------------------------ 4. service annotations (needed for context and for the service task)
    svc, ann, joined = service_rows(name, inner, decoded, args.service_sni)
    ann.to_csv(OUT / f"{name}_service_annotations.csv", index=False)
    svc.to_csv(OUT / f"{name}_service_prefix20_10s.csv", index=False)

    def endpoints(sni):
        a = ann.loc[ann.sni.eq(sni) & ann.server_port.ge(0)]
        return sorted(set(zip(a.server_ip, a.server_port)))

    c2_ep, benign_ep = endpoints(args.service_sni), endpoints(args.benign_sni)
    S["endpoints"] = {"experimental_service": [f"{a}:{b}" for a, b in c2_ep], "benign_upload_service": [f"{a}:{b}" for a, b in benign_ep]}

    def to_endpoint(eps):
        m = np.zeros(len(inner), bool)
        for ip, port in eps:
            m |= (inner.direction.eq(1) & inner.inner_dst.eq(ip) & inner.destination_port.eq(port)) | \
                 (inner.direction.eq(-1) & inner.inner_src.eq(ip) & inner.source_port.eq(port))
        return m & inner.inner_protocol.eq(6).to_numpy()

    inner["c2"] = to_endpoint(c2_ep)
    inner["benign"] = to_endpoint(benign_ep)

    # device of each marked execution: the terminal that starts talking to the experimental service after the start mark
    c2 = inner.loc[inner.c2]
    per_ue = c2.groupby("ue_ip").agg(first_s=("relative_s", "min"), last_s=("relative_s", "max"), packets=("ue_ip", "size"),
                                     up_bytes=("inner_len_declared", lambda x: int(x[c2.loc[x.index, "direction"].eq(1)].sum())),
                                     down_bytes=("inner_len_declared", lambda x: int(x[c2.loc[x.index, "direction"].eq(-1)].sum()))).reset_index()
    S["executions"] = []
    for s in spans:
        cand = per_ue.loc[(per_ue.first_s >= s["start_s"] - 1) & (per_ue.first_s <= s["stop_s"])]
        if len(cand) != 1:
            S["executions"].append({"name": s["name"], "ue_ip": None, "candidates": cand.ue_ip.tolist()})
            continue
        ue = cand.ue_ip.iloc[0]
        g = c2.loc[c2.ue_ip.eq(ue)]
        after = g.loc[g.relative_s.gt(s["stop_s"])]
        S["executions"].append({
            "name": s["name"], "ue_ip": ue, "start_mark_s": s["start_s"], "first_packet_s": float(g.relative_s.min()),
            "last_packet_s": float(g.relative_s.max()), "stop_mark_s": s["stop_s"],
            "packets": int(len(g)), "up_bytes": int(g.loc[g.direction.eq(1)].inner_len_declared.sum()),
            "down_bytes": int(g.loc[g.direction.eq(-1)].inner_len_declared.sum()),
            "connections": int(joined.loc[joined.frame_number.isin(g.frame_number)].connection_id.nunique()),
            "packets_after_stop": int(len(after)), "bytes_after_stop": int(after.inner_len_declared.sum()),
            "up_bytes_after_stop": int(after.loc[after.direction.eq(1)].inner_len_declared.sum()),
            "ul_teids": sorted(f"{t:x}" for t in inner.loc[inner.ue_ip.eq(ue) & inner.direction.eq(1)].gtp_teid.unique()),
            "dl_teids": sorted(f"{t:x}" for t in inner.loc[inner.ue_ip.eq(ue) & inner.direction.eq(-1)].gtp_teid.unique())})
    ben = inner.loc[inner.benign]
    S["benign_service_by_ue"] = {
        ue: {"packets": int(len(g)), "first_s": float(g.relative_s.min()), "last_s": float(g.relative_s.max()),
             "up_bytes": int(g.loc[g.direction.eq(1)].inner_len_declared.sum()),
             "down_bytes": int(g.loc[g.direction.eq(-1)].inner_len_declared.sum()),
             "connections": int(joined.loc[joined.frame_number.isin(g.frame_number)].connection_id.nunique())}
        for ue, g in ben.groupby("ue_ip")}
    S["traffic_by_ue"] = {ue: {"packets": int(len(g)), "bytes": int(g.inner_len_declared.sum()), "first_s": float(g.relative_s.min()),
                               "last_s": float(g.relative_s.max())} for ue, g in inner.loc[inner.ue_ip.ne("")].groupby("ue_ip")}

    # ------------------------------------------------------------------ 5. period task: two-second windows, labels from the marks only
    rep = bgf.loc[bgf.frame_number.eq(bgf.byte_group)]
    bins = np.unique(np.floor(rep.relative_s / WIDTH).astype(int))
    for st in STEPS:
        st["start_s"], st["stop_s"] = (st["start_us"] - t0) / 1e6, (st["stop_us"] - t0) / 1e6
    marks = [x for st in STEPS for x in (st["start_s"], st["stop_s"])]
    wrows, excluded = [], collections.Counter()
    STEP_OF = {}
    NO_TRAFFIC = {i for i, s in enumerate(spans, 1) if not c2.relative_s.between(s["start_s"], s["stop_s"]).any()}
    S["marked_executions_without_service_traffic"] = [spans[i - 1]["name"] for i in sorted(NO_TRAFFIC)]
    ib = np.floor(inner.relative_s / WIDTH).astype(int)
    by_bin = dict(tuple(inner.groupby(ib)))
    empty = inner.iloc[0:0]
    for b in bins:
        start, end = float(b * WIDTH), float((b + 1) * WIDTH)
        if end > capture_end:
            excluded["partial_capture_end"] += 1
            continue
        if any(start <= m < end for m in marks):
            excluded["contains_a_mark"] += 1
            continue
        mid = (start + end) / 2
        inside = [i for i, s in enumerate(spans, 1) if s["start_s"] <= mid <= s["stop_s"]]
        step = [st for st in STEPS if st["start_s"] <= mid <= st["stop_s"]]
        if not step or step[0]["kind"] == "unclassified":
            excluded["unclassified_by_operator"] += 1
            continue
        assert bool(inside) == (step[0]["kind"] == "attack")
        if inside and inside[0] in NO_TRAFFIC:
            excluded["marked_execution_without_service_traffic"] += 1
            continue
        STEP_OF[int(b)] = step[0]["name"]
        v = by_bin.get(int(b), empty)
        row = {"window_id": int(b), "start": start, "end": end, "label": int(bool(inside)), "execution": inside[0] if inside else 0,
               "c2_packets": int(v.c2.sum()), "benign_packets": int(v.benign.sum()),
               "benign_up_bytes": int(v.loc[v.benign & v.direction.eq(1)].inner_len_declared.sum()),
               "benign_down_bytes": int(v.loc[v.benign & v.direction.eq(-1)].inner_len_declared.sum())}
        row.update(features(v, WIDTH))
        wrows.append(row)
    V = pd.DataFrame(wrows)
    WMETA = ["window_id", "start", "end", "label", "execution", "c2_packets", "benign_packets", "benign_up_bytes", "benign_down_bytes"]
    S["period_windows"] = {"windows": int(len(V)), "execution": int(V.label.sum()), "other": int((1 - V.label).sum()), "excluded": dict(excluded)}

    # reference models, refitted exactly as published on capture B
    bg3 = pd.read_csv(P / "ransomware-3_byte_groups.csv.gz", usecols=["epoch_us"])
    spans_b = label_intervals(ROOT / "recursos" / "attack_log_wireshark.txt")
    cutoff = (spans_b[0][1] - int(bg3.epoch_us.iloc[0])) / 1e6
    windows_b = pd.read_csv(P / "inner_windows_all_observed_headers_2s.csv")
    cols_b = [c for c in windows_b if c not in ["window_id", "start", "end", "label", "block_id"]]
    assert set(cols_b) == set(c for c in V if c not in WMETA)
    sets = groups(cols_b)
    tr, te = temporal_split(windows_b, cutoff, 5, "forward")
    train_b, test_b = windows_b.iloc[tr], windows_b.iloc[te]
    stored = pd.read_csv(P / "followup_metrics.csv").set_index("case")
    yv = V.label.to_numpy()
    S["period"] = {}
    period_models = {}
    for group in ("selected_5", "directional"):
        for kind in ("logistic", "forest"):
            case = f"inner_all_observed_headers_2s_forward_{group}_{kind}"
            runs = []
            for seed in (SEEDS if group == "selected_5" else SEEDS[:1]):
                m = model_pipeline(kind, seed, CONFIG, 5 if group == "selected_5" else None)
                m.fit(train_b[sets[group]], train_b.label.to_numpy())
                if seed == 42:
                    res_b, _ = metrics(test_b.label.to_numpy(), m.predict_proba(test_b[sets[group]])[:, 1])
                    ref_b = stored.loc[case]
                    assert (res_b["tn"], res_b["fp"], res_b["fn"], res_b["tp"]) == (ref_b.tn, ref_b.fp, ref_b.fn, ref_b.tp), case
                    period_models[case] = m
                prob = m.predict_proba(V[sets[group]])[:, 1]
                sc, pred = score(yv, prob)
                sc["seed"] = seed
                sc["selected"] = list(m[:-1].get_feature_names_out()) if group == "selected_5" else None
                runs.append(sc)
                if seed == 42:
                    V[f"p_{group}_{kind}"] = prob
                    V[f"pred_{group}_{kind}"] = pred
            ba = [r["balanced_accuracy"] for r in runs]
            S["period"][case] = {"seed42": runs[0], "capture_b_seed42_balanced_accuracy": float(ref_b.balanced_accuracy),
                                 "seeds": {"n": len(ba), "mean": float(np.mean(ba)), "sd": float(np.std(ba, ddof=1)) if len(ba) > 1 else None,
                                           "min": float(min(ba)), "max": float(max(ba)), "values": [float(x) for x in ba]}}
    V.to_csv(OUT / f"{name}_period_windows.csv", index=False)

    head = "inner_all_observed_headers_2s_forward_selected_5_logistic"
    pred = V["pred_selected_5_logistic"].to_numpy()
    S["period"][head]["block_bootstrap_ci95_10s"] = block_bootstrap(yv, pred, 5)
    S["period"][head]["block_bootstrap_ci95_20s"] = block_bootstrap(yv, pred, 10)

    def rate(mask, positive):
        n = int(mask.sum())
        k = int((pred[mask] == positive).sum())
        return {"windows": n, "correct": k, "rate": k / n if n else None, "ci95": cp(k, n)}

    neg, pos = V.label.eq(0).to_numpy(), V.label.eq(1).to_numpy()
    c2w, benw = V.c2_packets.gt(0).to_numpy(), V.benign_packets.gt(0).to_numpy()
    benup = V.benign_up_bytes.gt(V.benign_down_bytes).to_numpy() & benw
    S["period_context"] = {
        "sensitivity_by_execution": {spans[i - 1]["name"]: rate(V.execution.eq(i).to_numpy(), 1) for i in range(1, len(spans) + 1)},
        "specificity_other_windows_without_either_service": rate(neg & ~c2w & ~benw, 0),
        "specificity_other_windows_with_benign_service": rate(neg & benw & ~c2w, 0),
        "specificity_other_windows_with_benign_uploads": rate(neg & benup & ~c2w, 0),
        "specificity_other_windows_with_experimental_service_after_stop": rate(neg & c2w, 0),
        "execution_windows_with_benign_service_too": int((pos & benw).sum()),
    }
    step_name = V.window_id.map(STEP_OF)
    S["period_by_step"] = {n: {"label": int(g.label.iloc[0]), "windows": int(len(g)), "classified_as_execution": int(pred[g.index.to_numpy()].sum()),
                               "with_experimental_service": int(g.c2_packets.gt(0).sum()), "with_benign_service": int(g.benign_packets.gt(0).sum())}
                           for n, g in V.groupby(step_name, sort=False)}
    S["steps"] = [{k: st[k] for k in ("name", "kind", "start_s", "stop_s")} for st in STEPS]
    alt = c2w.astype(int)
    sc_alt, _ = score(alt, V["p_selected_5_logistic"].to_numpy())
    S["period_with_service_presence_labels"] = sc_alt
    # windows where the only large upload is the benign one, against windows with the experimental service
    S["period_benign_upload_versus_experimental"] = {
        "benign_upload_windows_flagged": rate(benup & ~c2w, 1), "experimental_service_windows_flagged": rate(c2w & ~benw, 1)}

    # ------------------------------------------------------------------ 6. service task: connections, labels from the server name only
    svc_a = pd.read_csv(P / "ransomware-2_service_prefix20_10s.csv")
    svc_b = pd.read_csv(P / "ransomware-3_service_prefix20_10s.csv")
    SMETA = ["connection_id", "capture", "label", "row_id", "packet_count", "observed_duration"]
    scols = [c for c in svc_a if c not in SMETA]
    assert set(scols) == set(c for c in svc if c not in SMETA)
    ssets = groups(scols, flow=True)
    ysv = svc.label.to_numpy()
    svc = svc.merge(ann[["connection_id", "sni", "ue_ip", "server_port", "up_bytes", "down_bytes"]], on="connection_id", validate="one_to_one")
    S["service_connections"] = {
        "tcp_connections_seen": int(len(ann)), "annotated": int(len(svc)), "experimental_service": int(ysv.sum()), "other": int((1 - ysv).sum()),
        "by_ue": {ue: {str(k): int(v) for k, v in g.label.value_counts().items()} for ue, g in svc.groupby("ue_ip")},
        "top_other_sni": svc.loc[svc.label.eq(0)].sni.value_counts().head(12).to_dict(),
        "benign_upload_service_connections": int(svc.sni.eq(args.benign_sni).sum()),
        "packet_count_quantiles": {k: float(v) for k, v in svc.groupby("label").packet_count.median().items()},
    }
    S["service"] = {}
    for group in ("selected_5", "directional"):
        for kind in ("forest", "logistic"):
            case = f"service_oct_to_nov_prefix20_10s_{group}_{kind}"
            runs = []
            for seed in (SEEDS if group == "selected_5" else SEEDS[:1]):
                m = model_pipeline(kind, seed, CONFIG, 5 if group == "selected_5" else None)
                m.fit(svc_a[ssets[group]], svc_a.label.to_numpy())
                if seed == 42:
                    res_b, _ = metrics(svc_b.label.to_numpy(), m.predict_proba(svc_b[ssets[group]])[:, 1])
                    ref_b = stored.loc[case]
                    assert (res_b["tn"], res_b["fp"], res_b["fn"], res_b["tp"]) == (ref_b.tn, ref_b.fp, ref_b.fn, ref_b.tp), case
                prob = m.predict_proba(svc[ssets[group]])[:, 1]
                sc, spred = score(ysv, prob)
                sc["seed"] = seed
                sc["selected"] = list(m[:-1].get_feature_names_out()) if group == "selected_5" else None
                runs.append(sc)
                if seed == 42:
                    svc[f"p_{group}_{kind}"] = prob
                    svc[f"pred_{group}_{kind}"] = spred
            ba = [r["balanced_accuracy"] for r in runs]
            S["service"][case] = {"seed42": runs[0], "capture_b_seed42_balanced_accuracy": float(ref_b.balanced_accuracy),
                                  "seeds": {"n": len(ba), "mean": float(np.mean(ba)), "sd": float(np.std(ba, ddof=1)) if len(ba) > 1 else None,
                                            "min": float(min(ba)), "max": float(max(ba)), "values": [float(x) for x in ba]}}
    svc.to_csv(OUT / f"{name}_service_predictions.csv", index=False)
    sp = svc["pred_selected_5_forest"].to_numpy()
    isb = svc.sni.eq(args.benign_sni).to_numpy()
    S["service_context"] = {
        "benign_upload_service": {"connections": int(isb.sum()), "flagged_as_experimental": int(sp[isb].sum()), "ci95": cp(int(sp[isb].sum()), int(isb.sum()))},
        "experimental_by_ue": {ue: {"connections": int(len(g)), "recognised": int(g.pred_selected_5_forest.sum())}
                               for ue, g in svc.loc[svc.label.eq(1)].groupby("ue_ip")},
        "other_by_ue": {ue: {"connections": int(len(g)), "flagged": int(g.pred_selected_5_forest.sum())}
                        for ue, g in svc.loc[svc.label.eq(0)].groupby("ue_ip")},
        "flagged_other_sni": svc.loc[svc.label.eq(0) & svc.pred_selected_5_forest.eq(1)].sni.value_counts().to_dict(),
    }
    # distance of the new experimental connections to the training ones in the five selected features (same check as for capture B)
    m5 = model_pipeline("forest", 42, CONFIG, 5)
    m5.fit(svc_a[ssets["selected_5"]], svc_a.label.to_numpy())
    pre = m5[:3]
    names_all, sel = list(pre.get_feature_names_out()), list(m5[:-1].get_feature_names_out())
    idx = [names_all.index(s) for s in sel]
    Za, Zv = pre.transform(svc_a[ssets["selected_5"]])[:, idx], pre.transform(svc[ssets["selected_5"]])[:, idx]
    d = np.sqrt(((Zv[:, None, :] - Za[None, :, :]) ** 2).sum(-1))
    nn, arg = d.min(1), d.argmin(1)
    ya = svc_a.label.to_numpy()
    S["service_nearest_training_connection"] = {
        "selected_features": sel,
        "experimental_identical_to_a_training_vector": int(((nn == 0) & (ysv == 1)).sum()),
        "experimental_nearest_is_experimental": int(((ya[arg] == 1) & (ysv == 1)).sum()),
        "experimental_median_distance": float(np.median(nn[ysv == 1])) if ysv.sum() else None,
        "other_median_distance": float(np.median(nn[ysv == 0])) if (1 - ysv).sum() else None,
        "experimental_feature_medians_new": svc.loc[svc.label.eq(1), sel].median().to_dict(),
        "experimental_feature_medians_training": svc_a.loc[svc_a.label.eq(1), sel].median().to_dict(),
    }

    text = json.dumps(S, indent=1, default=lambda o: o.item() if hasattr(o, "item") else str(o))
    (OUT / f"{name}_validation_summary.json").write_text(text, encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()
