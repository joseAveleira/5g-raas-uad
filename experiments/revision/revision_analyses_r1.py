"""Analyses for Reviewer 1, comments 8, 9, 10 and 12. Captures A and B only; TShark is not needed.

    python experiments/revision/revision_analyses_r1.py

Outputs: experiments/revision/results/revision_r1_summary.json and CSV tables.
"""
from pathlib import Path
import json, math, sys
import numpy as np
import pandas as pd
from scipy.stats import binomtest

HERE = Path(__file__).resolve().parent
EXP = HERE.parent
ROOT = EXP.parent
sys.path.insert(0, str(EXP)); sys.path.insert(0, str(EXP / "pcap_analysis"))
from src.evaluation import metrics, model_pipeline  # noqa: E402
from src.data import temporal_split  # noqa: E402
from evaluate_recovery import label_intervals  # noqa: E402

P, R, OUT = EXP / "pcap_analysis" / "results", EXP / "results", HERE / "results"
CONFIG = json.loads((EXP / "config.json").read_text())
S = {}


def ba(y, p):
    y, p = np.asarray(y), np.asarray(p)
    return float(((p[y == 1] == 1).mean() + (p[y == 0] == 0).mean()) / 2)


def conf(y, p):
    y, p = np.asarray(y), np.asarray(p)
    return {"tn": int(((p == 0) & (y == 0)).sum()), "fp": int(((p == 1) & (y == 0)).sum()),
            "fn": int(((p == 0) & (y == 1)).sum()), "tp": int(((p == 1) & (y == 1)).sum())}


bg3 = pd.read_csv(P / "ransomware-3_byte_groups.csv.gz")
spans = label_intervals(ROOT / "recursos" / "attack_log_wireshark.txt")
t0 = int(bg3.epoch_us.iloc[0])
cutoff = (spans[0][1] - t0) / 1e6
rel = [((lo - t0) / 1e6, (hi - t0) / 1e6) for lo, hi in spans]

# ================================================================== comment 8: paired ablation of header recovery
preds = pd.read_csv(P / "followup_predictions.csv.gz")
rng = np.random.default_rng(42)
rows = []
for group in ("basic", "directional", "selected_5", "capture_context"):
    for kind in ("logistic", "forest"):
        a = preds.loc[preds.case.eq(f"inner_complete_only_2s_forward_{group}_{kind}")].sort_values("start")
        b = preds.loc[preds.case.eq(f"inner_all_observed_headers_2s_forward_{group}_{kind}")].sort_values("start")
        assert np.array_equal(a.window_id, b.window_id) and np.array_equal(a.label, b.label)
        y, pa, pb = a.label.to_numpy(int), a.prediction.to_numpy(int), b.prediction.to_numpy(int)
        ca, cb = pa == y, pb == y
        only_a, only_b = int((ca & ~cb).sum()), int((~ca & cb).sum())
        diffs = []
        for _ in range(10000):
            ix = rng.integers(0, len(y), len(y))
            if y[ix].min() == y[ix].max():
                continue
            diffs.append(ba(y[ix], pb[ix]) - ba(y[ix], pa[ix]))
        lo, hi = np.percentile(diffs, [2.5, 97.5])
        rows.append({"features": group, "model": kind, "windows": int(len(y)), "ba_complete_only": ba(y, pa), "ba_all_headers": ba(y, pb),
                     "difference": ba(y, pb) - ba(y, pa), "paired_bootstrap_ci_low": float(lo), "paired_bootstrap_ci_high": float(hi),
                     "both_correct": int((ca & cb).sum()), "only_complete_correct": only_a, "only_all_headers_correct": only_b,
                     "both_wrong": int((~ca & ~cb).sum()),
                     "mcnemar_exact_p": float(binomtest(only_b, only_a + only_b, 0.5).pvalue) if only_a + only_b else 1.0})
abl = pd.DataFrame(rows)

# same five variables in both views (fixed definitions, no selection step)
FIVE = ["up_size_p90", "up_declared_byte_rate", "tcp_payload_declared_mean", "up_declared_byte_fraction", "down_declared_byte_fraction"]
fixed = {}
for view in ("complete_only", "all_observed_headers"):
    w = pd.read_csv(P / f"inner_windows_{view}_2s.csv")
    tr, te = temporal_split(w, cutoff, 5, "forward")
    for kind in ("logistic", "forest"):
        m = model_pipeline(kind, 42, CONFIG, None)
        m.fit(w.iloc[tr][FIVE], w.iloc[tr].label.to_numpy())
        res, pred = metrics(w.iloc[te].label.to_numpy(), m.predict_proba(w.iloc[te][FIVE])[:, 1])
        fixed[(view, kind)] = (w.iloc[te].window_id.to_numpy(), w.iloc[te].label.to_numpy(int), np.asarray(pred, int))
for kind in ("logistic", "forest"):
    wa, y, pa = fixed[("complete_only", kind)]
    wb, yb, pb = fixed[("all_observed_headers", kind)]
    assert np.array_equal(wa, wb) and np.array_equal(y, yb)
    ca, cb = pa == y, pb == y
    only_a, only_b = int((ca & ~cb).sum()), int((~ca & cb).sum())
    diffs = []
    for _ in range(10000):
        ix = rng.integers(0, len(y), len(y))
        if y[ix].min() == y[ix].max():
            continue
        diffs.append(ba(y[ix], pb[ix]) - ba(y[ix], pa[ix]))
    lo, hi = np.percentile(diffs, [2.5, 97.5])
    rows.append({"features": "fixed_5_all_header_variables", "model": kind, "windows": int(len(y)), "ba_complete_only": ba(y, pa), "ba_all_headers": ba(y, pb),
                 "difference": ba(y, pb) - ba(y, pa), "paired_bootstrap_ci_low": float(lo), "paired_bootstrap_ci_high": float(hi),
                 "both_correct": int((ca & cb).sum()), "only_complete_correct": only_a, "only_all_headers_correct": only_b,
                 "both_wrong": int((~ca & ~cb).sum()),
                 "mcnemar_exact_p": float(binomtest(only_b, only_a + only_b, 0.5).pvalue) if only_a + only_b else 1.0})
abl = pd.DataFrame(rows)
abl.to_csv(OUT / "recovery_paired_ablation.csv", index=False)
S["recovery_paired_ablation"] = abl.to_dict("records")
sel = pd.read_csv(P / "retained_features.csv")
S["selected_5_by_view"] = {v: sel.loc[sel.case.eq(f"inner_{v}_2s_forward_selected_5_logistic"), "feature"].tolist() for v in ("complete_only", "all_observed_headers")}

# ================================================================== comment 9: redundancy between GTP length and frame length (windows)
feat = pd.read_csv(R / "features" / "candidate_collapsed_all_2s.csv")
gcols = [c for c in feat if "gtp_length" in c or "gtp_len" in c]
fcols = [c for c in feat if c.startswith(("frame_len", "len_", "size_")) or "frame_len" in c]
S["window_feature_columns"] = {"gtp": gcols, "frame": fcols}
corr = feat[gcols + fcols].corr(method="pearson")
pairs = [{"gtp_feature": g, "frame_feature": f, "pearson_r": float(corr.loc[g, f])} for g in gcols for f in fcols if np.isfinite(corr.loc[g, f])]
pairs = sorted(pairs, key=lambda d: -abs(d["pearson_r"]))
pd.DataFrame(pairs).to_csv(OUT / "gtp_frame_length_window_correlations.csv", index=False)
S["gtp_frame_window_correlation_top"] = pairs[:8]
wm = pd.read_csv(R / "metrics" / "window_metrics.csv")
main = wm.loc[wm.representation.eq("candidate_collapsed") & wm.scope.eq("all") & wm.width.eq(2) & wm.direction.eq("forward") & wm.seed.eq(42)]
S["csv_feature_sets_forward"] = main[["feature_set", "model", "retained_features", "balanced_accuracy", "roc_auc"]].to_dict("records")

# ================================================================== comment 10: empirical p-values for every principal model
ctrl = pd.read_csv(R / "metrics" / "circular_shift_controls.csv")
S["csv_shift_controls"] = {}
for kind in ("logistic", "forest"):
    vals = ctrl.loc[ctrl.model.eq(kind), "balanced_accuracy"].to_numpy()
    feats = int(ctrl.loc[ctrl.model.eq(kind), "input_features"].iloc[0])
    obs_row = main.loc[main.model.eq(kind) & main.input_features.eq(feats)]
    obs = float(obs_row.balanced_accuracy.iloc[0])
    S["csv_shift_controls"][kind] = {"feature_set": obs_row.feature_set.iloc[0], "observed_ba": obs, "shifts": int(len(vals)),
                                     "min": float(vals.min()), "median": float(np.median(vals)), "max": float(vals.max()),
                                     "ge_observed": int((vals >= obs - 1e-12).sum()),
                                     "empirical_p": float((1 + (vals >= obs - 1e-12).sum()) / (1 + len(vals)))}
inner_ctrl = pd.read_csv(OUT / "period_label_controls.csv")
stored = pd.read_csv(P / "followup_metrics.csv").set_index("case")
S["all_header_controls"] = {}
for case, g in inner_ctrl.groupby("case"):
    obs = float(stored.loc[case, "balanced_accuracy"])
    for control, h in g.groupby("control"):
        v = h.balanced_accuracy.to_numpy()
        S["all_header_controls"][f"{case.replace('inner_all_observed_headers_2s_forward_', '')}|{control}"] = {
            "observed_ba": obs, "n": int(len(v)), "min": float(v.min()), "q25": float(np.quantile(v, .25)), "median": float(np.median(v)),
            "q75": float(np.quantile(v, .75)), "q95": float(np.quantile(v, .95)), "max": float(v.max()),
            "ge_observed": int((v >= obs - 1e-12).sum()), "empirical_p": float((1 + (v >= obs - 1e-12).sum()) / (1 + len(v)))}

# ================================================================== comment 12: execution log against network activity
i3 = pd.read_csv(P / "ransomware-3_inner_headers.csv.gz")
SERVER = "54.83.92.74"   # experimental service in capture B (see revision_summary.json)
svc = i3.loc[i3.inner_protocol.eq(6) & (i3.inner_src.eq(SERVER) | i3.inner_dst.eq(SERVER))].copy()
svc["fin_rst"] = (svc.tcp_flags.astype(int) & 0x05) != 0
svc["syn"] = (svc.tcp_flags.astype(int) & 0x12) == 0x02
timing = []
for n, (a, b) in enumerate(rel, 1):
    nxt = rel[n][0] if n < len(rel) else float(i3.relative_s.max()) + 1
    prev = rel[n - 2][1] if n > 1 else -1.0
    d = svc.loc[svc.relative_s.gt(prev) & svc.relative_s.lt(nxt)]
    after = d.loc[d.relative_s.gt(b)]
    timing.append({"execution": n, "ue": d.ue_ip.mode().iloc[0], "start_s": a, "stop_s": b,
                   "first_service_packet_s": float(d.relative_s.min()), "last_service_packet_s": float(d.relative_s.max()),
                   "delay_start_to_first_packet_s": float(d.relative_s.min() - a), "last_packet_minus_stop_s": float(d.relative_s.max() - b),
                   "first_syn_s": float(d.loc[d.syn, "relative_s"].min()), "last_fin_or_rst_s": float(d.loc[d.fin_rst, "relative_s"].max()),
                   "connections": int(d.flow_id.nunique()), "packets_after_stop": int(len(after)), "bytes_after_stop": int(after.inner_len_declared.sum()),
                   "connections_active_after_stop": int(after.flow_id.nunique())})
pd.DataFrame(timing).to_csv(OUT / "log_versus_network_timing.csv", index=False)
S["log_versus_network"] = timing

pp = preds.loc[preds.case.eq("inner_all_observed_headers_2s_forward_selected_5_logistic")].sort_values("start")
y, pr = pp.label.to_numpy(int), pp.prediction.to_numpy(int)
bounds = [b for pair in rel for b in pair]
S["boundary_tolerance"] = []
for tol in (0, 2, 5, 10):
    keep = np.ones(len(pp), bool)
    for bnd in bounds:
        keep &= ~((pp.start.to_numpy() < bnd + tol) & (pp.end.to_numpy() > bnd - tol)) if tol else True
    S["boundary_tolerance"].append({"tolerance_s": tol, "windows": int(keep.sum()), "excluded": int((~keep).sum()),
                                    "balanced_accuracy": ba(y[keep], pr[keep]), **conf(y[keep], pr[keep])})
# transition class: windows up to 5 s after each STOP are a separate class and are not scored
keep = np.ones(len(pp), bool)
for a, b in rel:
    keep &= ~((pp.start.to_numpy() >= b - 2) & (pp.start.to_numpy() < b + 5))
S["transition_after_stop_5s"] = {"windows": int(keep.sum()), "excluded": int((~keep).sum()), "balanced_accuracy": ba(y[keep], pr[keep]), **conf(y[keep], pr[keep])}

(OUT / "revision_r1_summary.json").write_text(json.dumps(S, indent=2, default=lambda o: o.item() if hasattr(o, "item") else str(o)), encoding="utf-8")
print(json.dumps(S, indent=1, default=lambda o: o.item() if hasattr(o, "item") else str(o)))
