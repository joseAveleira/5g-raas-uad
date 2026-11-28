"""Unfiltered session (capture D, 27 November 2026): acquisition analysis. No model is fitted or applied here.

Capture D was recorded without a capture filter on the `any` pseudo-interface:

    sudo tcpdump -n -i any -s 0 -w raas_3_completa.pcap

tcpdump reported 3,525,080 packets captured, 4,411,625 received by filter and 0 dropped by the kernel. The raw
file also holds internal traffic of the core host (database and service-based-interface exchanges) and is not
released. The released file is its N2/N3 view, `raas_3_n2n3.pcap`: the frames that the capture filter of
captures A-C keeps,

    udp port 9999 or udp port 2152 or sctp or port 38462 or port 38472 or port 38412 or port 2153

plus the non-initial IPv4 fragments exchanged between the two N3 endpoints. `--raw` rebuilds that view from the
raw file for those who hold it.

Steps
  1. filtered view: the frames of the N2/N3 view that the filter of captures A-C keeps (written to --work);
  2. repeat grouping of both views with the code used for captures A-C (audit_pcaps.audit);
  3. pairing of first fragments and continuations, and length of each continuation against the bytes that the
     bounded parser reports as missing;
  4. TShark with IPv4 reassembly on both views;
  5. fields read by the parser from the first fragment against the reassembled packet decoded by TShark;
  6. operator marks against the traffic of the experimental and benign services.

Run from the repository root (TShark is needed):

    python experiments/revision/unfiltered_session.py --pcap recursos/raas_3_n2n3.pcap \
        --marks recursos/sesion_2026-11-27_11-46.txt --date 2026-11-27 --utc-offset 1 --work <scratch dir>

The filtered view left in --work (`raas_3_filtered_view.pcap`) is the input of validation_session_d.py.
"""
from pathlib import Path
import argparse, collections, datetime, json, re, struct, subprocess, sys
import pandas as pd

HERE = Path(__file__).resolve().parent
EXP = HERE.parent
sys.path.insert(0, str(EXP))
sys.path.insert(0, str(EXP / "pcap_analysis"))
from audit_pcaps import audit, packets  # noqa: E402
from decode_inner import decode  # noqa: E402

OUT = HERE / "results"
U16 = struct.Struct("!H").unpack_from
UDP_PORTS, ANY_PORTS = {9999, 2152}, {38462, 38472, 38412, 2153}
S = {}


def filter_keeps(data):
    """True if the capture filter of captures A-C matches this Linux cooked-capture frame (IPv4)."""
    if len(data) < 36 or U16(data, 14)[0] != 0x0800:
        return False
    ihl = (data[16] & 15) * 4
    proto = data[25]
    if proto == 132:
        return True
    if U16(data, 22)[0] & 0x1FFF or proto not in (6, 17) or len(data) < 20 + ihl:
        return False                      # a non-initial fragment carries no port
    sport, dport = U16(data, 16 + ihl)[0], U16(data, 18 + ihl)[0]
    return (proto == 17 and (sport in UDP_PORTS or dport in UDP_PORTS)) or sport in ANY_PORTS or dport in ANY_PORTS


def copy_frames(source, target, keep):
    kept = total = 0
    with source.open("rb") as f, target.open("wb") as w:
        w.write(f.read(24))
        while True:
            h = f.read(16)
            if len(h) < 16:
                break
            data = f.read(struct.unpack_from("<I", h, 8)[0])
            total += 1
            if keep(data):
                kept += 1
                w.write(h)
                w.write(data)
    return total, kept


def analyse(path):
    """Inner headers of the representatives, and pairing of every continuation with its first fragment."""
    t0 = None
    rows, errors, klass = [], collections.Counter(), collections.Counter()
    pending, paired = {}, []
    orphan = tail_ok = offset_ok = 0
    for frame, us, data, wire in packets(path):
        if t0 is None:
            t0 = us
        if len(data) < 36 or U16(data, 14)[0] != 0x0800:
            klass["not_ipv4"] += 1
            continue
        fo = U16(data, 22)[0]
        off, mf = (fo & 0x1FFF) * 8, bool(fo & 0x2000)
        klass["non_initial_fragment" if off else "first_fragment" if mf else "unfragmented"] += 1
        ihl = (data[16] & 15) * 4
        key = (data[28:32], data[32:36], U16(data, 20)[0])
        if off:
            first = pending.pop(key, None)
            if first is None:
                orphan += 1
                continue
            paired.append((frame, first))
            tail_ok += (U16(data, 18)[0] - ihl) == first["inner_missing_bytes"] and not mf
            offset_ok += off == first["first_payload"]
            continue
        try:
            parsed = decode(data)
        except ValueError as e:
            errors[str(e)] += 1
            continue
        if parsed is None:
            continue
        rec = parsed[0]
        rec.update({"frame_number": frame, "epoch_us": us, "relative_s": (us - t0) / 1e6})
        rows.append(rec)
        if mf:
            rec["first_payload"] = U16(data, 18)[0] - ihl
            pending[key] = rec
    inner = pd.DataFrame(rows)
    part = inner.loc[inner.outer_mf.eq(1)]
    summary = {"representatives_by_class": dict(klass), "gtp_inner_observations": int(len(inner)), "parse_errors": dict(errors),
               "partial_inner_observations": int(len(part)),
               "missing_tail_equals_inner_len_minus_1456": int((part.inner_missing_bytes == part.inner_len_declared - 1456).sum()),
               "partial_inner_len": {"min": int(part.inner_len_declared.min()), "max": int(part.inner_len_declared.max())},
               "complete_inner_len_max": int(inner.loc[inner.outer_mf.eq(0)].inner_len_declared.max()),
               "continuations_paired_with_a_first_fragment": len(paired), "continuations_without_first_fragment": orphan,
               "first_fragments_without_continuation": len(pending),
               "continuation_length_equals_parser_missing_bytes": int(tail_ok),
               "continuation_offset_equals_first_fragment_payload": int(offset_ok),
               "ue_addresses": sorted(x for x in inner.ue_ip.unique() if x),
               "outer_endpoints": {f"{a}>{b}": int(c) for (a, b), c in inner.groupby(["outer_src", "outer_dst"]).size().items()}}
    return inner, t0, paired, summary


def tshark_fields(path, fields, display=None, tls_port=None):
    cmd = ["tshark", "-n", "-2", "-r", str(path), "-o", "ip.defragment:TRUE"]
    if tls_port:
        cmd += ["-d", f"tcp.port=={tls_port},tls"]
    if display:
        cmd += ["-Y", display]
    cmd += ["-T", "fields", "-E", "separator=;", "-E", "occurrence=a", "-E", "aggregator=|"]
    for f in fields:
        cmd += ["-e", f]
    res = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", check=True)
    return [dict(zip(fields, line.split(";"))) for line in res.stdout.splitlines()]


def reassembly(path):
    rows = tshark_fields(path, ["frame.number", "ip.reassembled.length", "gtp.teid", "frame.protocols"])
    t = pd.DataFrame(rows)
    return {"records": int(len(t)), "reassembled_datagrams": int(t["ip.reassembled.length"].ne("").sum()),
            "reassembled_with_gtp_decoded": int((t["ip.reassembled.length"].ne("") & t["gtp.teid"].ne("")).sum()),
            "gtp_decoded_records": int(t["gtp.teid"].ne("").sum()),
            "records_left_as_ip_data": int(t["frame.protocols"].str.endswith(":ip:data").sum())}


def read_steps(path, date, offset_hours, t0):
    tz = datetime.timezone(datetime.timedelta(hours=offset_hours))
    y, mo, d = map(int, date.split("-"))

    def rel(h, m, s):
        return datetime.datetime(y, mo, d, int(h), int(m), 0, tzinfo=tz).timestamp() + float(s) - t0 / 1e6

    steps, name = [], None
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        line = line.strip()
        m = re.match(r"(\d\d):(\d\d):(\d\d\.\d+)\s*-\s*(\d\d):(\d\d):(\d\d\.\d+)", line)
        if m and name:
            steps.append({"name": name, "start_s": rel(m[1], m[2], m[3]), "stop_s": rel(m[4], m[5], m[6])})
        elif line.endswith(":") and not line.startswith("SYNCR"):
            name = line[:-1]
    return steps


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pcap", type=Path, required=True, help="N2/N3 view of capture D (raas_3_n2n3.pcap)")
    ap.add_argument("--raw", type=Path, help="raw unfiltered capture; if given, the N2/N3 view is rebuilt from it into --pcap")
    ap.add_argument("--n3", nargs=2, default=["192.168.70.129", "192.168.70.134"], help="the two N3 endpoints")
    ap.add_argument("--marks", type=Path, required=True)
    ap.add_argument("--date", required=True)
    ap.add_argument("--utc-offset", type=float, default=1.0)
    ap.add_argument("--server", default="15.235.243.224", help="address of the server of both services")
    ap.add_argument("--service-port", type=int, default=5000)
    ap.add_argument("--benign-port", type=int, default=443)
    ap.add_argument("--work", type=Path, required=True)
    args = ap.parse_args()
    args.work.mkdir(parents=True, exist_ok=True)
    OUT.mkdir(exist_ok=True)

    if args.raw:
        n3 = {bytes(int(x) for x in a.split(".")) for a in args.n3}

        def in_view(data):
            if filter_keeps(data):
                return True
            return (len(data) >= 36 and U16(data, 14)[0] == 0x0800 and data[25] == 17 and bool(U16(data, 22)[0] & 0x1FFF)
                    and data[28:32] in n3 and data[32:36] in n3)

        total, kept = copy_frames(args.raw, args.pcap, in_view)
        S["raw_capture"] = {"file": args.raw.name, "records": total, "records_in_n2n3_view": kept}

    # 1. filtered view
    filtered = args.work / "raas_3_filtered_view.pcap"
    total, kept = copy_frames(args.pcap, filtered, filter_keeps)
    S["views"] = {"n2n3_view_records": total, "kept_by_the_filter_of_captures_a_to_c": kept, "removed_by_that_filter": total - kept}

    # 2. repeats
    for label, path in (("n2n3_view", args.pcap), ("filtered_view", filtered)):
        rep = audit(path, args.work)
        groups = pd.read_csv(args.work / f"{path.stem}_byte_groups.csv.gz")
        S[label] = {"file": path.name, "sha256": rep["sha256"], "bytes": int(rep["bytes"]), "records": int(rep["packets"]),
                    "duration_s": float(rep["duration_s"]), "truncated_frames": int(rep["truncated_frames"]),
                    "byte_identical_repeats_1ms": int(rep["byte_identical_network_repeats_1ms"]),
                    "repeat_percent": 100 * rep["byte_identical_network_repeats_1ms"] / rep["packets"],
                    "representatives": int(rep["retained_network_observations"]), "sll_type_pairs": rep["sll_type_pairs"],
                    "byte_group_sizes": {int(k): int(v) for k, v in groups.byte_group.value_counts().value_counts().sort_index().items()}}
    complete_c = args.work / f"{args.pcap.stem}_byte_collapsed.pcap"
    filtered_c = args.work / "raas_3_filtered_view_byte_collapsed.pcap"

    # 3. fragments and parser
    inner_f, t0, _, S["filtered_view"]["parser"] = analyse(filtered_c)
    _, _, paired, S["n2n3_view"]["parser"] = analyse(complete_c)

    # 4. reassembly
    S["tshark_version"] = subprocess.run(["tshark", "--version"], capture_output=True, text=True).stdout.splitlines()[0]
    S["n2n3_view"]["tshark_reassembly"] = reassembly(complete_c)
    S["filtered_view"]["tshark_reassembly"] = reassembly(filtered_c)

    # 5. parser against the reassembled packets
    fields = ["frame.number", "ip.src", "ip.dst", "ip.len", "gtp.teid", "tcp.srcport", "tcp.dstport", "tcp.len", "udp.srcport", "udp.dstport"]
    truth = {int(r["frame.number"]): r for r in tshark_fields(complete_c, fields, "ip.reassembled.length", args.service_port)}
    C = collections.Counter()
    for frame, rec in paired:
        t = truth.get(frame)
        if t is None:
            C["continuation_not_reassembled"] += 1
            continue
        src, dst, ln = t["ip.src"].split("|"), t["ip.dst"].split("|"), t["ip.len"].split("|")
        ok = {"inner_src": len(src) > 1 and src[1] == rec["inner_src"], "inner_dst": len(dst) > 1 and dst[1] == rec["inner_dst"],
              "inner_length": len(ln) > 1 and int(ln[1]) == rec["inner_len_declared"],
              "teid": t["gtp.teid"] != "" and int(t["gtp.teid"].split("|")[0], 16) == rec["gtp_teid"]}
        if rec["inner_protocol"] == 6:
            ok["ports"] = t["tcp.srcport"].split("|")[0] == str(rec["source_port"]) and t["tcp.dstport"].split("|")[0] == str(rec["destination_port"])
            ok["payload_length"] = t["tcp.len"].split("|")[0] == str(rec["transport_payload_declared"])
        elif rec["inner_protocol"] == 17:
            sp, dp = t["udp.srcport"].split("|"), t["udp.dstport"].split("|")
            ok["ports"] = len(sp) > 1 and sp[1] == str(rec["source_port"]) and dp[1] == str(rec["destination_port"])
        C["fragmented_packets"] += 1
        C["all_fields_agree"] += all(ok.values())
        for k, v in ok.items():
            C[f"agree_{k}"] += bool(v)
            C[f"checked_{k}"] += 1
    S["parser_against_reassembled_packets"] = dict(C)

    # 6. marks against the traffic
    d = inner_f
    tcp = d.inner_protocol.eq(6)
    up, down = d.direction.eq(1), d.direction.eq(-1)

    def to_port(port):
        return tcp & ((up & d.inner_dst.eq(args.server) & d.destination_port.eq(port)) | (down & d.inner_src.eq(args.server) & d.source_port.eq(port)))

    d["c2"], d["benign"] = to_port(args.service_port), to_port(args.benign_port)
    S["capture_first_utc"] = datetime.datetime.fromtimestamp(t0 / 1e6, datetime.timezone.utc).isoformat()
    S["steps"] = []
    for s in read_steps(args.marks, args.date, args.utc_offset, t0):
        w = d.loc[d.relative_s.between(s["start_s"], s["stop_s"])]
        S["steps"].append({
            "name": s["name"], "start_s": round(s["start_s"], 3), "stop_s": round(s["stop_s"], 3), "packets": int(len(w)),
            "experimental_service_packets": int(w.c2.sum()), "experimental_service_up_bytes": int(w.loc[w.c2 & w.direction.eq(1)].inner_len_declared.sum()),
            "benign_service_packets": int(w.benign.sum()), "benign_service_up_bytes": int(w.loc[w.benign & w.direction.eq(1)].inner_len_declared.sum()),
            "benign_service_down_bytes": int(w.loc[w.benign & w.direction.eq(-1)].inner_len_declared.sum()),
            "experimental_service_by_ue": {k: int(v) for k, v in w.loc[w.c2].groupby("ue_ip").size().items()},
            "benign_service_by_ue": {k: int(v) for k, v in w.loc[w.benign].groupby("ue_ip").size().items()}})
    S["traffic_by_ue"] = {ue: {"packets": int(len(g)), "bytes": int(g.inner_len_declared.sum())} for ue, g in d.loc[d.ue_ip.ne("")].groupby("ue_ip")}

    text = json.dumps(S, indent=1, default=lambda o: o.item() if hasattr(o, "item") else str(o))
    (OUT / "raas_3_acquisition.json").write_text(text, encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()
