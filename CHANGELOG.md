# Changelog

## v1.2.0 (November 2026)

Second validation session, added during the peer review of the manuscript. No file of v1.1.0 was changed except the documentation.

- Capture D (27 November 2026), recorded without a capture filter: its N2/N3 view `raas_3_n2n3.pcap`, distributed with the archived release, and its operator marks `recursos/sesion_2026-11-27_11-46.txt`.
- `experiments/revision/unfiltered_session.py`: views of capture D, repeat grouping, pairing of first fragments and continuations, TShark reassembly and comparison of the parser with the reassembled packets.
- `experiments/revision/validation_session_d.py`: the two published five-feature models applied once to capture D.
- Results `experiments/revision/results/raas_3_*`.

## v1.1.0 (26 November 2026)

Additions made during the peer review of the manuscript. No file of v1.0.0 was changed except the documentation.

- `experiments/revision/revision_analyses.py` and `revision_analyses_r1.py`: confidence intervals, seed variability, label-permutation controls, near-duplicate and ablation checks, device-held-out evaluation, label contamination and timing analyses on captures A and B.
- `experiments/revision/parser_conformance.py`: conformance suite of the bounded GTP-U parser.
- `experiments/revision/validation_session.py`: the two published five-feature models applied once to a validation capture recorded on 26 November 2026 (`raas_2.pcap`), with its operator marks, inner headers, windows, connection annotations and predictions.
- `experiments/revision/regenerate_csv.py`: TShark export command of `ransomware_dataset.csv`, recovered from the CSV header and compared with the released CSV.
- `experiments/revision/ACQUISITION_CHECKLIST.md`: checklist for new acquisitions.
- `recursos/external.json`: location and checksums of the validation capture, which is distributed with the archived release because of its size.

## v1.0.0 (16 October 2026)

First public release.
