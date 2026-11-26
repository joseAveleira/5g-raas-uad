"""Conformance tests of the bounded GTP-U/inner-header parser (experiments/pcap_analysis/decode_inner.py).

Packets are built here byte by byte, independently of Scapy and TShark, so the expected value of every
field is known by construction. Run from the repository root:

    python experiments/revision/parser_conformance.py

The script exits with an error if any property fails and writes results/parser_conformance.json.
"""
from pathlib import Path
import itertools, json, random, struct, sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "pcap_analysis"))
from decode_inner import decode  # noqa: E402

UE, SERVER = bytes([12, 1, 1, 133]), bytes([192, 0, 2, 1])


def ipv4(src, dst, proto, payload, options=b"", ident=7, total=None, frag=0):
    ihl = 20 + len(options)
    assert ihl % 4 == 0
    total = ihl + len(payload) if total is None else total
    return struct.pack("!BBHHHBBH4s4s", 0x40 | (ihl // 4), 0, total, ident, frag, 64, proto, 0, src, dst) + options + payload


def tcp(sport, dport, flags, window, options=b"", payload=b""):
    off = 20 + len(options)
    assert off % 4 == 0
    return struct.pack("!HHIIBBHHH", sport, dport, 1, 2, (off // 4) << 4, flags, window, 0, 0) + options + payload


def udp(sport, dport, payload):
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def ext(kind, content, nxt):
    """One extension header: length (4-octet units), content, next type. `kind` is the type announced by the previous header."""
    body = bytes([(len(content) + 2) // 4]) + content + bytes([nxt])
    assert len(body) % 4 == 0
    return body


def gtpu(teid, inner, e=0, s=0, pn=0, chain=(), msg=255, version=1, pt=1):
    """chain: list of (type, content). Returns the GTP-U message and the header length."""
    opt = b""
    if e or s or pn:
        first = chain[0][0] if (e and chain) else 0
        opt = struct.pack("!HBB", 0x1234 if s else 0, 0x56 if pn else 0, first)
        if e:
            for n, (kind, content) in enumerate(chain):
                nxt = chain[n + 1][0] if n + 1 < len(chain) else 0
                opt += ext(kind, content, nxt)
    flags = (version << 5) | (pt << 4) | (e << 2) | (s << 1) | pn
    return struct.pack("!BBHI", flags, msg, len(opt) + len(inner), teid) + opt + inner, 8 + len(opt)


def frame(inner_ip, outer_options=b"", **kw):
    g, header = gtpu(0xABCD0123, inner_ip, **kw)
    outer = ipv4(bytes([192, 168, 70, 129]), bytes([192, 168, 70, 134]), 17, udp(2152, 2152, g), options=outer_options)
    return bytes(14) + b"\x08\x00" + outer, header


PSC_UL = (0x85, bytes([0x10, 0x05]))             # PDU Session Container, UL, QFI 5
PSC_DL = (0x85, bytes([0x00, 0x09]))             # DL, QFI 9
PSC_LONG = (0x85, bytes([0x10, 0x45, 0, 0, 0, 0]))  # 8-octet container
CHAINS = {
    "none": (), "psc_ul": (PSC_UL,), "psc_dl": (PSC_DL,), "psc_long": (PSC_LONG,),
    "udp_port+psc": ((0x40, bytes([0x08, 0x68])), PSC_UL),
    "psc+pdcp": (PSC_DL, (0xC0, bytes([0x00, 0x01]))),
    "nr_ran+psc+sci": ((0x84, bytes(6)), PSC_UL, (0x20, bytes([0x01, 0x00]))),
}
INNER_OPTS = {"ihl5": b"", "ihl6": bytes([1, 1, 1, 0]), "ihl15": bytes([1] * 39 + [0])}
results = {"failures": []}


def check(cond, what):
    if not cond:
        results["failures"].append(what)


# ------------------------------------------------------------------ 1. valid packets: every field equals its constructed value
n = 0
for (cname, chain), (e, s, pn), (oname, iopt), proto, tcp_opt, outer_opt in itertools.product(
        CHAINS.items(), itertools.product((0, 1), repeat=3), INNER_OPTS.items(), (6, 17, 1), (b"", bytes([1, 1, 1, 0] * 3)), (b"", bytes([1, 1, 1, 0]))):
    if chain and not e:
        continue
    if proto != 6 and tcp_opt:
        continue
    payload = bytes(120)
    l4 = tcp(40000, 443, 0x18, 501, tcp_opt, payload) if proto == 6 else udp(40000, 443, payload) if proto == 17 else bytes([8, 0, 0, 0]) + payload
    inner = ipv4(UE, SERVER, proto, l4, options=iopt)
    data, header = frame(inner, outer_options=outer_opt, e=e, s=s, pn=pn, chain=chain)
    tag = f"valid {cname} e{e}s{s}p{pn} {oname} proto{proto} tcpopt{len(tcp_opt)} outeropt{len(outer_opt)}"
    try:
        rec, _, _ = decode(data)
    except Exception as exc:  # noqa: BLE001
        check(False, tag + f" raised {exc!r}"); continue
    has_psc = e and any(k == 0x85 for k, _ in chain)
    want_type = None if not has_psc else (chain[[k for k, _ in chain].index(0x85)][1][0] >> 4)
    want_qfi = None if not has_psc else (chain[[k for k, _ in chain].index(0x85)][1][1] & 63)
    check(rec["gtp_teid"] == 0xABCD0123 and rec["gtp_header_bytes"] == header, tag + " gtp header")
    check((rec["pdu_type"], rec["qfi"]) == (want_type, want_qfi), tag + " pdu session container")
    check((rec["inner_src"], rec["inner_dst"], rec["inner_protocol"], rec["inner_len_declared"]) == ("12.1.1.133", "192.0.2.1", proto, len(inner)), tag + " inner ip")
    check(rec["inner_missing_bytes"] == 0 and rec["gtp_missing_bytes"] == 0 and rec["direction"] == 1, tag + " completeness/direction")
    if proto == 6:
        check((rec["source_port"], rec["destination_port"], rec["tcp_flags"], rec["tcp_window_raw"]) == (40000, 443, 0x18, 501), tag + " tcp")
        check(rec["transport_payload_declared"] == len(payload), tag + " tcp payload")
    elif proto == 17:
        check((rec["source_port"], rec["destination_port"]) == (40000, 443) and rec["transport_payload_declared"] == len(payload), tag + " udp")
    n += 1
results["valid_packets"] = n

# ------------------------------------------------------------------ 2. truncation sweep: fragment-like and snap-like
sweep = {"cases": 0, "decoded": 0, "rejected": 0, "skipped": 0}
bases = []
for chain in (CHAINS["psc_ul"], CHAINS["nr_ran+psc+sci"], CHAINS["none"]):
    for proto, iopt, tcp_opt in ((6, b"", b""), (6, INNER_OPTS["ihl6"], bytes([1, 1, 1, 0] * 3)), (17, b"", b"")):
        l4 = tcp(40000, 443, 0x10, 777, tcp_opt, bytes(200)) if proto == 6 else udp(40000, 443, bytes(200))
        inner = ipv4(UE, SERVER, proto, l4, options=iopt)
        data, header = frame(inner, e=1 if chain else 0, chain=chain)
        need = header + 20 + len(iopt) + ((20 + len(tcp_opt)) if proto == 6 else 8)  # GTP bytes needed for complete headers
        bases.append((data, inner, need, proto))
for data, inner, need, proto in bases:
    full_gtp = len(data) - 16 - 20 - 8
    for cut in range(0, len(data)):
        for mode in ("fragment", "snap"):
            piece = bytearray(data[:cut])
            if mode == "fragment" and cut >= 16 + 20:
                struct.pack_into("!H", piece, 16 + 2, cut - 16)        # outer total length = bytes present
                struct.pack_into("!H", piece, 16 + 6, 0x2000)          # more fragments
            sweep["cases"] += 1
            try:
                out = decode(bytes(piece))
            except ValueError:
                sweep["rejected"] += 1
                check(cut - 16 - 20 - 8 < need, f"truncation {mode} cut {cut}: rejected although headers are complete")
                continue
            except Exception as exc:  # noqa: BLE001
                check(False, f"truncation {mode} cut {cut}: raised {exc!r}"); continue
            if out is None:
                sweep["skipped"] += 1
                check(cut < 16 + 20 + 8 + 8 or cut - 16 - 20 - 8 < 8, f"truncation {mode} cut {cut}: skipped a decodable packet")
                continue
            rec = out[0]
            sweep["decoded"] += 1
            got = cut - 16 - 20 - 8
            check(got >= need, f"truncation {mode} cut {cut}: decoded with incomplete headers")
            check(rec["inner_len_declared"] == len(inner) and rec["gtp_missing_bytes"] == full_gtp - got, f"truncation {mode} cut {cut}: lengths")
            check(rec["inner_bytes_observed"] + rec["inner_missing_bytes"] == len(inner), f"truncation {mode} cut {cut}: observed + missing")
            check(rec["destination_port"] == 443 and rec["inner_dst"] == "192.0.2.1", f"truncation {mode} cut {cut}: header values")
results["truncation_sweep"] = sweep

# ------------------------------------------------------------------ 3. malformed and unsupported input
inner_ok = ipv4(UE, SERVER, 6, tcp(40000, 443, 0x10, 1, b"", bytes(40)))
good, _ = frame(inner_ok, e=1, chain=(PSC_UL,))
G = 16 + 20 + 8          # start of GTP-U
I = G + 12 + 4           # start of inner IPv4 for the reference packet
malformed = {}


def expect(name, data, outcome):
    try:
        out = decode(bytes(data))
        got = "skipped" if out is None else "decoded"
    except ValueError:
        got = "rejected"
    except Exception as exc:  # noqa: BLE001
        got = f"crash {exc!r}"
    malformed[name] = got
    check(got == outcome, f"malformed {name}: {got}, expected {outcome}")


def mutate(offset, value, base=good):
    d = bytearray(base); d[offset:offset + len(value)] = value; return d


expect("extension length zero", mutate(G + 12, b"\x00"), "rejected")
expect("extension length beyond message", mutate(G + 12, b"\xff"), "rejected")
loop, _ = frame(inner_ok, e=1, chain=tuple((0x85, bytes([0x10, 0x05])) for _ in range(40)))
expect("more than 32 extension headers", loop, "rejected")
expect("GTP length shorter than optional header", mutate(G + 2, struct.pack("!H", 2)), "rejected")
expect("inner IHL below 5", mutate(I, b"\x44"), "rejected")
expect("inner total length below IHL", mutate(I + 2, struct.pack("!H", 8)), "rejected")
expect("inner IPv6", mutate(I, b"\x60"), "rejected")
expect("inner non-initial fragment", mutate(I + 6, struct.pack("!H", 5)), "rejected")
expect("TCP data offset below 5", mutate(I + 20 + 12, b"\x40"), "rejected")
small, _ = frame(ipv4(UE, SERVER, 6, tcp(40000, 443, 0x10, 1, b"", bytes(8))), e=1, chain=(PSC_UL,))
expect("TCP data offset beyond datagram", mutate(I + 20 + 12, b"\xf0", base=small), "rejected")
expect("outer protocol TCP", mutate(16 + 9, b"\x06"), "skipped")
expect("outer non-initial fragment", mutate(16 + 6, struct.pack("!H", 3)), "skipped")
expect("other UDP ports", mutate(16 + 20, struct.pack("!HH", 53, 53)), "skipped")
expect("GTP version 2", mutate(G, bytes([(2 << 5) | 0x10 | 4])), "skipped")
expect("GTP prime (PT=0)", mutate(G, bytes([(1 << 5) | 4])), "skipped")
for msg, label in ((1, "echo request"), (26, "error indication"), (254, "end marker")):
    expect(f"GTP-U {label}", mutate(G + 1, bytes([msg])), "skipped")
expect("not IPv4 ethertype", mutate(14, b"\x86\xdd"), "skipped")
expect("frame shorter than 36 bytes", good[:35], "skipped")
results["malformed"] = malformed

# ------------------------------------------------------------------ 4. random mutation: only ValueError may be raised
rng = random.Random(42)
fuzz = {"cases": 0, "decoded": 0, "rejected": 0, "skipped": 0}
pool = [b[0] for b in bases] + [good, loop]
for _ in range(50000):
    d = bytearray(rng.choice(pool))
    for _ in range(rng.randint(1, 6)):
        d[rng.randrange(len(d))] = rng.randrange(256)
    if rng.random() < 0.5:
        d = d[:rng.randrange(len(d) + 1)]
    fuzz["cases"] += 1
    try:
        out = decode(bytes(d))
        fuzz["skipped" if out is None else "decoded"] += 1
        if out is not None:
            r = out[0]
            check(r["inner_bytes_observed"] <= len(d) and r["inner_missing_bytes"] >= 0, "fuzz: observed bytes exceed the frame")
    except ValueError:
        fuzz["rejected"] += 1
    except Exception as exc:  # noqa: BLE001
        check(False, f"fuzz raised {exc!r}")
results["random_mutation"] = fuzz

# ------------------------------------------------------------------ 5. rejections in the real captures (from the packaged validation report)
real = json.loads((HERE.parent / "pcap_analysis" / "results" / "inner_header_validation.json").read_text())
results["real_captures"] = [{"capture": r["capture"], "decoded": r["gtp_inner_observations"], "parse_errors": r["parse_errors"]} for r in real]
results["failed_checks"] = len(results["failures"])
(HERE / "results").mkdir(exist_ok=True)
(HERE / "results" / "parser_conformance.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
print(json.dumps({k: v for k, v in results.items() if k != "malformed"}, indent=1))
print("malformed:", malformed)
sys.exit(1 if results["failures"] else 0)
