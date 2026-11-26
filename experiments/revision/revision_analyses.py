"""Additional analyses requested during peer review. Captures A (ransomware-2) and B (ransomware-3) only.

Run from the repository root (TShark is not needed):

    python experiments/revision/revision_analyses.py

It reuses the packaged tables under experiments/results and experiments/pcap_analysis/results,
the fixed model settings of experiments/config.json and the same pipelines as the original study.
Outputs are written to experiments/revision/results/.
"""
from pathlib import Path
import json, math, sys
import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
EXP = HERE.parent
ROOT = EXP.parent
sys.path.insert(0, str(EXP))
sys.path.insert(0, str(EXP / "pcap_analysis"))
from src.evaluation import metrics, model_pipeline  # noqa: E402
from src.data import temporal_split  # noqa: E402
from evaluate_recovery import groups, label_intervals  # noqa: E402

P = EXP / "pcap_analysis" / "results"
R = EXP / "results"
OUT = HERE / "results"
OUT.mkdir(exist_ok=True)
CONFIG = json.loads((EXP / "config.json").read_text())
SEEDS = [42, 17, 73, 7, 101]
SERVICE_SNI = "dnr-test.com"
S = {}  # summary written to revision_summary.json


def ba_from(res):
    return float(res["balanced_accuracy"])


def mcc(tn, fp, fn, tp):
    den = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    return float((tp * tn - fp * fn) / den) if den else float("nan")


def q(a, qs=(0, .05, .25, .5, .75, .95, 1)):
    a = np.asarray(a, float)
    return {f"q{int(x*100):02d}": float(np.quantile(a, x)) for x in qs} if len(a) else {}


# ------------------------------------------------------------------ shared inputs
inner = {n: pd.read_csv(P / f"ransomware-{n}_inner_headers.csv.gz") for n in (2, 3)}
bg = {n: pd.read_csv(P / f"ransomware-{n}_byte_groups.csv.gz") for n in (2, 3)}
csv_path = ROOT / "recursos" / "ransomware_dataset.csv"
if not csv_path.exists():
    csv_path = ROOT / "recursos" / "ransomware_dataset.csv.gz"
raw = pd.read_csv(csv_path, low_memory=False)
spans = label_intervals(ROOT / "recursos" / "attack_log_wireshark.txt")
t0 = int(bg[3].epoch_us.iloc[0])
t_end = int(bg[3].epoch_us.iloc[-1])
cutoff = (spans[0][1] - t0) / 1e6
exec_seconds = sum(hi - lo for lo, hi in spans) / 1e6
base_seconds = (t_end - t0) / 1e6 - exec_seconds


def in_exec(epoch_us):
    e = np.asarray(epoch_us)
    m = np.zeros(len(e), bool)
    for lo, hi in spans:
        m |= (e >= lo) & (e <= hi)
    return m


def which_span(epoch_us):
    e = np.asarray(epoch_us)
    out = np.zeros(len(e), int)
    for i, (lo, hi) in enumerate(spans, 1):
        out[(e >= lo) & (e <= hi)] = i
    return out


stored = pd.read_csv(P / "followup_metrics.csv").set_index("case")

# ================================================================== 1. period task: shifted and block-permuted labels
windows = pd.read_csv(P / "inner_windows_all_observed_headers_2s.csv")
META = ["window_id", "start", "end", "label", "block_id"]
columns = [c for c in windows if c not in META]
sets = groups(columns)
tr, te = temporal_split(windows, cutoff, 5, "forward")
train, test = windows.iloc[tr], windows.iloc[te]
ytr, yte = train.label.to_numpy(), test.label.to_numpy()


def fit_period(group, kind, y=None, seed=42):
    k = 5 if group == "selected_5" else None
    m = model_pipeline(kind, seed, CONFIG, k)
    m.fit(train[sets[group]], ytr if y is None else y)
    res, _ = metrics(yte, m.predict_proba(test[sets[group]])[:, 1])
    return m, res


shifts = np.unique(np.linspace(1, len(ytr) - 1, 20, dtype=int))
rows = []
S["period_controls"] = {}
for group in ("selected_5", "directional"):
    for kind in ("logistic", "forest"):
        case = f"inner_all_observed_headers_2s_forward_{group}_{kind}"
        model, base = fit_period(group, kind)
        ref = stored.loc[case]
        assert (base["tn"], base["fp"], base["fn"], base["tp"]) == (ref.tn, ref.fp, ref.fn, ref.tp), case
        vals = []
        for s in shifts:
            _, res = fit_period(group, kind, np.roll(ytr, s))
            rows.append({"case": case, "control": "circular_shift", "parameter": int(s), **res})
            vals.append(ba_from(res))
        vals = np.array(vals)
        obs = ba_from(base)
        S["period_controls"][case] = {
            "observed_ba": obs, "roc_auc": float(base["roc_auc"]),
            "mcc": mcc(base["tn"], base["fp"], base["fn"], base["tp"]),
            "shift_n": int(len(vals)), "shift_min": float(vals.min()), "shift_median": float(np.median(vals)),
            "shift_max": float(vals.max()), "shift_ge_observed": int((vals >= obs - 1e-12).sum()),
            "shift_empirical_p": float((1 + (vals >= obs - 1e-12).sum()) / (1 + len(vals))),
        }

rng = np.random.default_rng(42)
for group in ("selected_5", "directional"):
    case = f"inner_all_observed_headers_2s_forward_{group}_logistic"
    obs = S["period_controls"][case]["observed_ba"]
    for b in (5, 10):  # 10 s and 20 s blocks of two-second windows
        chunks = [ytr[i:i + b] for i in range(0, len(ytr), b)]
        vals = []
        for i in range(200):
            y = np.concatenate([chunks[j] for j in rng.permutation(len(chunks))])
            _, res = fit_period(group, "logistic", y)
            rows.append({"case": case, "control": f"block_permutation_{2*b}s", "parameter": i, **res})
            vals.append(ba_from(res))
        vals = np.array(vals)
        S["period_controls"][case][f"block{2*b}s"] = {
            "n": 200, "blocks": len(chunks), "min": float(vals.min()), "median": float(np.median(vals)),
            "p95": float(np.quantile(vals, .95)), "max": float(vals.max()),
            "ge_observed": int((vals >= obs - 1e-12).sum()),
            "empirical_p": float((1 + (vals >= obs - 1e-12).sum()) / 201)}
pd.DataFrame(rows).to_csv(OUT / "period_label_controls.csv", index=False)
S["period_train_label_sequence"] = "".join(map(str, ytr))

# ================================================================== 2. selected features and their ranking (period task)
m, _ = fit_period("selected_5", "logistic")
names = list(m[:3].get_feature_names_out())
scores = m.named_steps["select"].scores_
rank = pd.DataFrame({"feature": names, "mutual_information": scores}).sort_values("mutual_information", ascending=False)
rank["selected"] = rank.feature.isin(m[:-1].get_feature_names_out())
rank["rank"] = range(1, len(rank) + 1)
rank.to_csv(OUT / "period_selected5_mi_ranking.csv", index=False)
S["period_selected5_features"] = rank.loc[rank.selected, ["feature", "mutual_information"]].to_dict("records")
S["period_selected5_coefficients"] = dict(zip(m[:-1].get_feature_names_out(), map(float, m.named_steps["model"].coef_[0])))

# ================================================================== 3. service task tables
svc_tr = pd.read_csv(P / "ransomware-2_service_prefix20_10s.csv")
svc_te = pd.read_csv(P / "ransomware-3_service_prefix20_10s.csv")
SMETA = ["connection_id", "capture", "label", "row_id", "packet_count", "observed_duration"]
scols = [c for c in svc_tr if c not in SMETA]
ssets = groups(scols, flow=True)
ann = pd.concat([pd.read_csv(P / f"ransomware-{n}_service_annotations.csv") for n in (2, 3)])
svc_tr = svc_tr.merge(ann[["connection_id", "ue_ip", "sni"]], on="connection_id", validate="one_to_one")
svc_te = svc_te.merge(ann[["connection_id", "ue_ip", "sni"]], on="connection_id", validate="one_to_one")


def fit_service(cols, kind, k=None, seed=42, a=None, b=None):
    a = svc_tr if a is None else a
    b = svc_te if b is None else b
    m = model_pipeline(kind, seed, CONFIG, k)
    m.fit(a[cols], a.label.to_numpy())
    res, _ = metrics(b.label.to_numpy(), m.predict_proba(b[cols])[:, 1])
    return m, res


# ---- 3a. seeds
seed_rows = []
for seed in SEEDS:
    for group in ("selected_5", "directional"):
        for kind in ("logistic", "forest"):
            k = 5 if group == "selected_5" else None
            mp = model_pipeline(kind, seed, CONFIG, k)
            mp.fit(train[sets[group]], ytr)
            res, _ = metrics(yte, mp.predict_proba(test[sets[group]])[:, 1])
            seed_rows.append({"task": "period", "group": group, "model": kind, "seed": seed,
                              "selected": ";".join(mp[:-1].get_feature_names_out()) if k else "", **res})
            ms, res = fit_service(ssets[group], kind, k, seed)
            seed_rows.append({"task": "service", "group": group, "model": kind, "seed": seed,
                              "selected": ";".join(ms[:-1].get_feature_names_out()) if k else "", **res})
seeds = pd.DataFrame(seed_rows)
seeds.to_csv(OUT / "seed_variability.csv", index=False)
agg = seeds.groupby(["task", "group", "model"]).agg(
    ba_mean=("balanced_accuracy", "mean"), ba_sd=("balanced_accuracy", lambda x: x.std(ddof=1)),
    ba_min=("balanced_accuracy", "min"), ba_max=("balanced_accuracy", "max"),
    auc_mean=("roc_auc", "mean"), auc_sd=("roc_auc", lambda x: x.std(ddof=1)),
    distinct_selections=("selected", "nunique")).reset_index()
agg.to_csv(OUT / "seed_variability_summary.csv", index=False)
S["seed_variability"] = agg.to_dict("records")

# ---- 3b. near-duplicate check in standardised feature space
m5, res5 = fit_service(ssets["selected_5"], "forest", 5)
pre = m5[:3]
Ztr = pre.transform(svc_tr[ssets["selected_5"]])
Zte = pre.transform(svc_te[ssets["selected_5"]])
fn = list(pre.get_feature_names_out())
sel = list(m5[:-1].get_feature_names_out())
idx = [fn.index(s) for s in sel]
S["service_selected5"] = {"features": sel, "confusion": {k: int(res5[k]) for k in ("tn", "fp", "fn", "tp")},
                          "roc_auc": float(res5["roc_auc"])}


def pairwise(a, b):
    return np.sqrt(((a[:, None, :] - b[None, :, :]) ** 2).sum(-1))


S["near_duplicates"] = {}
ytr_s, yte_s = svc_tr.label.to_numpy(), svc_te.label.to_numpy()
for label, cols_idx in (("directional_%d_features" % Ztr.shape[1], list(range(Ztr.shape[1]))), ("selected_5_features", idx)):
    d_tt = pairwise(Zte[:, cols_idx], Ztr[:, cols_idx])
    d_rr = pairwise(Ztr[:, cols_idx], Ztr[:, cols_idx])
    np.fill_diagonal(d_rr, np.inf)
    nn_test, arg = d_tt.min(1), d_tt.argmin(1)
    nn_train = d_rr.min(1)
    ref_med, ref_p05 = float(np.median(nn_train)), float(np.quantile(nn_train, .05))
    pred_1nn = ytr_s[arg]
    tn = int(((pred_1nn == 0) & (yte_s == 0)).sum()); fp = int(((pred_1nn == 1) & (yte_s == 0)).sum())
    fnn = int(((pred_1nn == 0) & (yte_s == 1)).sum()); tp = int(((pred_1nn == 1) & (yte_s == 1)).sum())
    S["near_duplicates"][label] = {
        "test_to_train_nn_distance": q(nn_test), "train_to_train_nn_distance": q(nn_train),
        "exact_duplicates_test_in_train": int((nn_test == 0).sum()),
        "test_below_train_median_nn": float((nn_test < ref_med).mean()),
        "test_below_train_p05_nn": float((nn_test < ref_p05).mean()),
        "positives_nn_distance": q(nn_test[yte_s == 1]), "negatives_nn_distance": q(nn_test[yte_s == 0]),
        "one_nn_confusion": {"tn": tn, "fp": fp, "fn": fnn, "tp": tp},
        "one_nn_balanced_accuracy": (tp / (tp + fnn) + tn / (tn + fp)) / 2,
    }
    pd.DataFrame({"connection_id": svc_te.connection_id, "label": yte_s, "nn_distance": nn_test,
                  "nn_train_connection": svc_tr.connection_id.to_numpy()[arg], "nn_train_label": pred_1nn}
                 ).to_csv(OUT / f"service_nearest_neighbours_{label}.csv", index=False)

# ---- 3c. ablations by direction and without TCP-window variables
direc = ssets["directional"]
subsets = {
    "directional (reference)": (direc, None),
    "client only (up_*)": ([c for c in direc if c.startswith("up_")], None),
    "server only (down_*)": ([c for c in direc if c.startswith("down_")], None),
    "without TCP window": ([c for c in direc if not c.startswith("tcp_window_raw")], None),
    "TCP window only": ([c for c in direc if c.startswith("tcp_window_raw")], None),
    "selected 5 without TCP window": ([c for c in direc if not c.startswith("tcp_window_raw")], 5),
}
ab = []
for name, (cols, k) in subsets.items():
    for kind in ("logistic", "forest"):
        mm, res = fit_service(cols, kind, k)
        ab.append({"subset": name, "model": kind, "input_features": len(cols),
                   "retained": ";".join(mm[:-1].get_feature_names_out()) if k else "",
                   "mcc": mcc(res["tn"], res["fp"], res["fn"], res["tp"]), **res})
ab = pd.DataFrame(ab)
ab.to_csv(OUT / "service_ablations.csv", index=False)
S["service_ablations"] = ab[["subset", "model", "input_features", "balanced_accuracy", "roc_auc", "tn", "fp", "fn", "tp", "retained"]].to_dict("records")

# ---- 3d. device-held-out service evaluation (device = local UE address)
S["service_by_ue"] = {
    "train_A": svc_tr.groupby(["ue_ip", "label"]).size().unstack(fill_value=0).to_dict("index"),
    "test_B": svc_te.groupby(["ue_ip", "label"]).size().unstack(fill_value=0).to_dict("index")}
dev = []
ues = sorted(set(svc_tr.ue_ip) | set(svc_te.ue_ip))
for held in ues:
    a = svc_tr.loc[svc_tr.ue_ip.ne(held)]
    b = svc_te.loc[svc_te.ue_ip.eq(held)]
    if a.label.nunique() < 2 or len(b) == 0:
        continue
    for group, kind in (("directional", "forest"), ("selected_5", "forest"), ("directional", "logistic")):
        k = 5 if group == "selected_5" else None
        _, res = fit_service(ssets[group], kind, k, a=a, b=b)
        dev.append({"design": "train A without this UE, test B on this UE", "held_out_ue": held, "group": group, "model": kind,
                    "train_neg": int((a.label == 0).sum()), "train_pos": int((a.label == 1).sum()),
                    "test_neg": int((b.label == 0).sum()), "test_pos": int((b.label == 1).sum()),
                    "tn": res["tn"], "fp": res["fp"], "fn": res["fn"], "tp": res["tp"],
                    "sensitivity": res["tp"] / max(res["tp"] + res["fn"], 1) if (res["tp"] + res["fn"]) else float("nan"),
                    "specificity": res["tn"] / max(res["tn"] + res["fp"], 1) if (res["tn"] + res["fp"]) else float("nan")})
pd.DataFrame(dev).to_csv(OUT / "service_device_held_out.csv", index=False)
S["service_device_held_out"] = dev

# ================================================================== 4. reverse-direction table
rev = stored.reset_index()
rev = rev.loc[rev.task.eq("period_windows") & rev.width.eq(2), ["scope", "direction", "group", "model", "train_normal", "train_execution",
                                                                  "test_normal", "test_execution", "balanced_accuracy", "f1", "roc_auc", "tn", "fp", "fn", "tp"]]
rev.to_csv(OUT / "period_forward_reverse_table.csv", index=False)
S["reverse_all_headers"] = rev.loc[rev.scope.eq("all_observed_headers") & rev.direction.eq("reverse")].to_dict("records")
S["forward_all_headers_auc"] = rev.loc[rev.scope.eq("all_observed_headers") & rev.direction.eq("forward"), ["group", "model", "balanced_accuracy", "roc_auc"]].to_dict("records")
S["service_auc"] = stored.loc[stored.task.eq("service_identity") & stored.scope.eq("prefix20_10s"), ["group", "model", "balanced_accuracy", "roc_auc"]].to_dict("records")

# ================================================================== 5. block bootstrap for BA (period, selected-5 logistic)
preds = pd.read_csv(P / "followup_predictions.csv.gz")
pp = preds.loc[preds.case.eq("inner_all_observed_headers_2s_forward_selected_5_logistic")].sort_values("start")
yb, pb = pp.label.to_numpy(int), pp.prediction.to_numpy(int)
rng = np.random.default_rng(42)
S["period_block_bootstrap"] = {"n_windows": int(len(yb))}
for L in (1, 5, 10):
    starts = np.arange(0, len(yb) - L + 1)
    nb = math.ceil(len(yb) / L)
    vals = []
    for _ in range(10000):
        ix = np.concatenate([np.arange(a, a + L) for a in rng.choice(starts, nb)])[:len(yb)]
        yy, qq = yb[ix], pb[ix]
        if yy.min() == yy.max():
            continue
        vals.append(((qq[yy == 1] == 1).mean() + (qq[yy == 0] == 0).mean()) / 2)
    S["period_block_bootstrap"][f"block_{2*L}s"] = {"valid_resamples": len(vals), "ci95": [float(x) for x in np.percentile(vals, [2.5, 97.5])]}

# ================================================================== 6. opacity after de-duplication; flow-level TCP; QUIC
i3 = inner[3].copy()
i3["exec"] = in_exec(i3.epoch_us)
rep = bg[3].drop_duplicates("byte_group", keep="first").copy()
rep["exec"] = in_exec(rep.epoch_us)
vis = pd.read_csv(R / "audit" / "protocol_visibility.csv")
S["opacity"] = {"csv": vis.to_dict("records"), "byte_representatives": {}}
for flag, name in ((False, "outside"), (True, "inside")):
    n = int((rep.exec == flag).sum())
    part = int(((i3.exec == flag) & i3.outer_mf.eq(1)).sum())
    gtp = int((i3.exec == flag).sum())
    S["opacity"]["byte_representatives"][name] = {"representatives": n, "first_fragments": part, "first_fragment_percent": 100 * part / n,
                                                  "recovered_gtp_observations": gtp, "gtp_percent": 100 * gtp / n}
tcp = i3.loc[i3.inner_protocol.eq(6)]
syn = tcp.loc[((tcp.tcp_flags.astype(int) & 0x12) == 0x02) & tcp.direction.eq(1)]
first_seen = i3.groupby("flow_id").agg(first=("epoch_us", "min"), bytes=("inner_len_declared", "sum"), packets=("flow_id", "size"),
                                         proto=("inner_protocol", "first")).reset_index()
first_seen["exec"] = in_exec(first_seen["first"])
S["flows"] = {"execution_seconds": exec_seconds, "baseline_seconds": base_seconds}
for flag, name, dur in ((False, "outside", base_seconds), (True, "inside", exec_seconds)):
    sub = i3.loc[i3.exec == flag]
    t = sub.loc[sub.inner_protocol.eq(6)]
    fl = first_seen.loc[(first_seen.exec == flag) & first_seen.proto.eq(6)]
    S["flows"][name] = {
        "tcp_connections_started_syn": int(syn.loc[syn.exec == flag].flow_id.nunique()),
        "tcp_connections_per_minute": float(syn.loc[syn.exec == flag].flow_id.nunique() / dur * 60),
        "tcp_packet_share_percent": float(100 * len(t) / len(sub)),
        "tcp_byte_share_percent": float(100 * t.inner_len_declared.sum() / sub.inner_len_declared.sum()),
        "tcp_bytes": int(t.inner_len_declared.sum()), "all_bytes": int(sub.inner_len_declared.sum()),
        "uplink_byte_share_percent": float(100 * sub.loc[sub.direction.eq(1)].inner_len_declared.sum() / sub.inner_len_declared.sum()),
        "tcp_flows_first_seen": int(len(fl)), "tcp_flow_bytes": q(fl.bytes, (.5, .9, .99, 1)),
    }
    quic = sub.loc[sub.inner_protocol.eq(17) & (sub.source_port.eq(443) | sub.destination_port.eq(443))]
    S["flows"][name]["udp443"] = {"observations": int(len(quic)), "inner_len": q(quic.inner_len_declared, (.5, .9, .99, 1)),
                                  "first_fragment_percent": float(100 * quic.outer_mf.eq(1).mean()),
                                  "inner_len_ge_1457_percent": float(100 * quic.inner_len_declared.ge(1457).mean())}
    pt = sub.loc[sub.outer_mf.eq(1)]
    S["flows"][name]["first_fragments_by_inner_protocol_direction"] = {
        f"proto{int(a)}_{'up' if b == 1 else 'down'}": int(c) for (a, b), c in pt.groupby(["inner_protocol", "direction"]).size().items()}
tok = raw.frame_protocols.astype(str).str.split(":")
is_quic = tok.map(lambda x: "quic" in x)
S["csv_quic"] = {}
for lab, name in ((0, "outside"), (1, "inside")):
    d = raw.loc[is_quic & raw.label.eq(lab)]
    S["csv_quic"][name] = {"records": int(len(d)), "mf_set": int(pd.to_numeric(d.ip_flags_mf, errors="coerce").fillna(0).astype(bool).sum())
                           if d.ip_flags_mf.dtype != object else int(d.ip_flags_mf.astype(str).str.lower().isin(["1", "true"]).sum()),
                           "frame_len": q(d.frame_len, (.5, .9, .99, 1)), "frame_len_ge_1500": int(d.frame_len.ge(1500).sum())}
S["csv_unsuffixed_fields"] = {c: {"non_null": int(raw[c].notna().sum()), "example": str(raw[c].dropna().iloc[0]) if raw[c].notna().any() else None}
                              for c in ["ip_flags_df", "ip_flags_mf", "ip_id", "ip_hdr_len", "ip_dsfield", "udp_checksum", "udp_stream",
                                        "ip_src", "ip_dst", "ip_proto", "ip_len", "ip_ttl", "udp_srcport", "udp_dstport", "udp_length",
                                        "eth_src", "eth_dst", "icmp_type", "icmp_code", "tls_handshake_cert_url_url_hash",
                                        "ip_src_1", "ip_dst_1", "ip_proto_1", "ip_len_1", "ip_ttl_1", "udp_srcport_1", "udp_dstport_1", "udp_length_1"]}
S["csv_protocol_tokens"] = {t: int(tok.map(lambda x, t=t: t in x).sum()) for t in ("icmp", "eth", "ip", "udp", "gtp", "tcp", "quic", "tls")}

# ================================================================== 7. device mapping and label contamination (capture B)
sni_rows = raw.loc[raw.tls_handshake_extensions_server_name.astype(str).str.lower().str.rstrip(".").eq(SERVICE_SNI), "frame_number"]
grp = bg[3].set_index("frame_number").byte_group
rep_frame = bg[3].groupby("byte_group").frame_number.min()
rep_frames = set(rep_frame.loc[grp.loc[sni_rows].to_numpy()].to_numpy())
hello = i3.loc[i3.source_frame.isin(rep_frames)]
server_ips = sorted(set(hello.loc[hello.direction.eq(1), "inner_dst"]))
S["experimental_service_server_ips_B"] = server_ips
i3["service"] = i3.inner_protocol.eq(6) & (i3.inner_src.isin(server_ips) | i3.inner_dst.isin(server_ips))
i3["span"] = which_span(i3.epoch_us)
S["ue_teids_B"] = {ue: {("uplink" if d == 1 else "downlink"): sorted(map(int, g.gtp_teid.unique())) for d, g in x.groupby("direction")}
                   for ue, x in i3.groupby("ue_ip")}
S["ue_teids_A"] = {ue: {("uplink" if d == 1 else "downlink"): sorted(map(int, g.gtp_teid.unique())) for d, g in x.groupby("direction")}
                   for ue, x in inner[2].groupby("ue_ip")}
svc = i3.loc[i3.service]
S["service_traffic_by_ue_and_interval_B"] = {
    f"{ue}|interval{sp}": {"packets": int(len(g)), "bytes": int(g.inner_len_declared.sum()),
                           "first_s": float(g.relative_s.min()), "last_s": float(g.relative_s.max())}
    for (ue, sp), g in svc.groupby(["ue_ip", "span"])}
S["contamination_B"] = {}
for sp in (0, 1, 2, "all_execution"):
    sub = i3.loc[i3.span.gt(0)] if sp == "all_execution" else i3.loc[i3.span.eq(sp)]
    tot_p, tot_b = len(sub), int(sub.inner_len_declared.sum())
    by = {ue: {"packets_percent": 100 * len(g) / tot_p, "bytes_percent": 100 * g.inner_len_declared.sum() / tot_b,
               "service_packets": int(g.service.sum())} for ue, g in sub.groupby("ue_ip")}
    S["contamination_B"][str(sp if sp != 0 else "baseline")] = {
        "packets": tot_p, "bytes": tot_b,
        "service_packets_percent": 100 * sub.service.mean(), "service_bytes_percent": 100 * sub.loc[sub.service].inner_len_declared.sum() / tot_b,
        "by_ue": by}
ctx = pd.read_csv(P / "period_error_service_context.csv")
ctx["has_service"] = ctx.service_packets.gt(0)
tab = ctx.groupby(["period_label", "has_service", "prediction"]).size().rename("windows").reset_index()
S["period_test_windows_by_service_presence"] = tab.to_dict("records")
alt = ctx.has_service.astype(int).to_numpy()
pr = ctx.prediction.to_numpy()
if len(np.unique(alt)) == 2:
    S["period_ba_with_service_presence_labels"] = {
        "positives": int(alt.sum()), "negatives": int((1 - alt).sum()),
        "balanced_accuracy": float(((pr[alt == 1] == 1).mean() + (pr[alt == 0] == 0).mean()) / 2),
        "tn": int(((pr == 0) & (alt == 0)).sum()), "fp": int(((pr == 1) & (alt == 0)).sum()),
        "fn": int(((pr == 0) & (alt == 1)).sum()), "tp": int(((pr == 1) & (alt == 1)).sum())}

# ================================================================== 8. field-based grouping against the byte-level reference (capture B)
rm = pd.read_csv(R / "audit" / "row_manifest.csv.gz")
assert len(rm) == len(bg[3]) == len(raw)
df = pd.DataFrame({"cg": rm.candidate_group.to_numpy(), "bgp": bg[3].byte_group.to_numpy(), "proto": raw.frame_protocols.to_numpy(),
                   "t": bg[3].epoch_us.to_numpy(), "pk": bg[3].sll_pkttype.to_numpy()})
cand_rep = df.duplicated("cg")
byte_rep = df.duplicated("bgp")
false_merge = cand_rep & (df.bgp != df.groupby("cg").bgp.transform("first"))
missed = byte_rep & (df.cg != df.groupby("bgp").cg.transform("first"))
sizes = df.bgp.value_counts()
span_us = df.groupby("bgp").t.agg(lambda x: x.max() - x.min())
pairs = df.loc[df.bgp.isin(sizes.index[sizes.eq(2)])].groupby("bgp").pk.agg(lambda x: f"{x.iloc[0]}->{x.iloc[1]}").value_counts()
S["deduplication_B"] = {
    "candidate_repeats": int(cand_rep.sum()), "byte_repeats": int(byte_rep.sum()),
    "false_merges": int(false_merge.sum()), "false_merge_percent_of_candidate_repeats": float(100 * false_merge.sum() / cand_rep.sum()),
    "missed_duplicates": int(missed.sum()), "missed_percent_of_byte_repeats": float(100 * missed.sum() / byte_rep.sum()),
    "missed_by_protocol_stack": df.loc[missed, "proto"].value_counts().head(8).to_dict(),
    "false_merge_by_protocol_stack": df.loc[false_merge, "proto"].value_counts().head(8).to_dict(),
    "byte_group_sizes": {int(k): int(v) for k, v in sizes.value_counts().sort_index().items()},
    "byte_group_span_us": q(span_us[sizes.gt(1)], (.5, .99, 1)),
    "pair_sll_types": {str(k): int(v) for k, v in pairs.items()},
    "packets_per_second_peak": int(df.groupby((df.t - df.t.iloc[0]) // 1_000_000).size().max()),
}
for n in (2,):
    szA = bg[n].byte_group.value_counts()
    S["deduplication_A"] = {"byte_group_sizes": {int(k): int(v) for k, v in szA.value_counts().sort_index().items()}}

(OUT / "revision_summary.json").write_text(json.dumps(S, indent=2, default=lambda o: o.item() if hasattr(o, "item") else str(o)), encoding="utf-8")
print(json.dumps(S, indent=1, default=lambda o: o.item() if hasattr(o, "item") else str(o)))
