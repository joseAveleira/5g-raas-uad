# Analyses added during peer review

`revision_analyses.py` reproduces the additional analyses reported in the revised manuscript. It uses captures A (`ransomware-2`) and B (`ransomware-3`) only, the packaged tables under `experiments/results` and `experiments/pcap_analysis/results`, the fixed settings of `experiments/config.json` and the same model pipelines as the original study. TShark is not needed.

```bash
python scripts/unpack_resources.py        # optional; the script also reads the .csv.gz
python experiments/revision/revision_analyses.py
```

Before running any control, the script refits the four all-header period models and checks that their confusion counts equal the stored ones.

## Outputs (`experiments/revision/results/`)

| File | Content |
|---|---|
| `revision_summary.json` | Every number quoted in the revised manuscript, grouped by analysis. |
| `period_label_controls.csv` | Circular-shift and block-permutation controls of the training labels for the selected-five and directional all-header models. |
| `period_selected5_mi_ranking.csv` | Mutual-information ranking and the five variables selected for the period task. |
| `period_forward_reverse_table.csv` | Forward and reverse period results with class support and confusion counts. |
| `seed_variability.csv`, `seed_variability_summary.csv` | Period and service models over seeds 42, 17, 73, 7 and 101. |
| `service_nearest_neighbours_*.csv` | Distance from each test connection to its nearest training connection in the standardised feature space. |
| `service_ablations.csv` | Client-only, server-only and no-TCP-window ablations of the service task. |
| `service_device_held_out.csv` | Service task with one local UE address held out. |

## Notes on the columns of `ransomware_dataset.csv`

- All populated IP and UDP columns describe the **outer** tunnel layer. This holds for the suffixed columns (`ip_src_1`, `ip_dst_1`, `ip_proto_1`, `ip_len_1`, `ip_ttl_1`, `udp_srcport_1`, `udp_dstport_1`, `udp_length_1`) and for the populated unsuffixed ones (`ip_flags_df`, `ip_flags_mf`, `ip_id`, `ip_hdr_len`, `ip_dsfield`, `udp_checksum`, `udp_stream`). The CSV holds no inner IP addresses; they are recovered from the packet bytes by `experiments/pcap_analysis/decode_inner.py`.
- Thirteen columns are entirely empty:
  - `eth_src`, `eth_dst`: the capture uses the Linux cooked-capture link type, which has no Ethernet header.
  - `icmp_type`, `icmp_code`: no record of this capture is decoded as ICMP.
  - `tls_handshake_cert_url_url_hash`: no TLS handshake in this capture carries that field.
  - `ip_src`, `ip_dst`, `ip_proto`, `ip_len`, `ip_ttl`, `udp_srcport`, `udp_dstport`, `udp_length`: their values are held by the corresponding suffixed columns. The original export command was not archived, so the cause is not documented.

## TShark export behind `ransomware_dataset.csv`

The original export command was not archived. The column names of the CSV are TShark field names with the dots replaced by underscores, so the field list can be recovered from the header. `regenerate_csv.py` recovers it, runs the equivalent export on capture B and compares every column:

```bash
python experiments/revision/regenerate_csv.py --pcap recursos/ransomware-3.pcap \
    --csv recursos/ransomware_dataset.csv.gz --work <scratch directory>
```

The command is written to `results/tshark_export_command.txt` (74 distinct fields, `-E occurrence=f`) and the comparison to `results/csv_regeneration_report.json`. With TShark 4.6.9, 58 of the 69 populated columns are identical in all 107,694 rows; the other 11 (`frame.protocols`, two frame deltas, two TCP analysis fields, two HTTP URIs and four TLS fields) differ in at most 214 rows, which we attribute to the dissector version. The columns `label`, `timestamp_human` and `type` were added after the export.

Capture B also shows which capture filter was used: its only TCP records outside the GTP-U tunnels are 30 records of local connections whose client ports are 38412, 38462 and 38472, the control-plane port numbers of the filter expression documented below for capture C.

## Device mapping in capture B (inferred, not recorded during acquisition)

| Local UE address | Device | Uplink TEIDs | Downlink TEIDs |
|---|---|---|---|
| 12.1.1.133 | Samsung S23 Ultra, first execution | 0x23, 0x2a | 0x278a6463, 0x639fcdee |
| 12.1.1.131 | Samsung S23 Ultra, second execution | 0x24, 0x29 | 0x5d4dbe05, 0x7e63c3d5 |
| 12.1.1.139 | Crosscall Z5 (by elimination), not infected | 0x28 | 0xb7c1c967 |

The mapping follows from which address exchanges traffic with the experimental service in each logged interval.

## Validation session (capture C)

`validation_session.py` applies the fixed configuration to capture C, which played no part in the choice of features, windows or models. It refits the published period models (first block of capture B) and service models (capture A), checks that they reproduce the stored confusion matrices, and applies them once to the new capture. Nothing is fitted or tuned on capture C. TShark is needed.

| | |
|---|---|
| File | `raas_2.pcap`, 390,832,326 bytes, 358,754 frames, 937.2 s |
| Date | 26 November 2026, 13:55:09 to 14:10:46 local time (UTC+1) |
| SHA-256 | `9549dc4eec3f6435fac117d74d9b08bcc8b71c7f0ead87c83906cf58606a935d` |
| Operator marks | `ataques_2026-11-26_13-56.txt` (start and stop of the three executions, local time) |
| Experimental service | server name `raas.dnr-workbench.es`, TCP port 5000 |
| Benign upload service | server name `5g.dnr-workbench.es`, TCP port 443, same server |

Capture command, as archived by the operator:

```bash
sudo tcpdump -n -iany "udp port 9999 or udp port 2152 or sctp or port 38462 or port 38472 or port 38412 or port 2153" -w raas_2.pcap
```

The command of captures A and B was not archived at the time; the operator confirms that it was the same. Capture C used a later build of the prototype, and its Samsung devices had been updated to Android 16.

The port filter cannot match non-initial IPv4 fragments, which carry no UDP header, so the capture holds first fragments only. The `any` pseudo-interface records each packet twice. The MTU and offload settings and the drop counters of the capture were not recorded.

```bash
python experiments/revision/validation_session.py --pcap recursos/raas_2.pcap \
    --marks recursos/ataques_2026-11-26_13-56.txt --date 2026-11-26 --utc-offset 1 --work <scratch directory>
```

The only difference from the TShark export of captures A and B is `-d tcp.port==5000,tls`, because the experimental service now listens on port 5000.

| Output (`experiments/revision/results/`) | Content |
|---|---|
| `raas_2_validation_summary.json` | Every number quoted in Section 4.5 of the revised manuscript. |
| `raas_2_inner_headers.csv.gz` | Inner headers recovered by the bounded parser. |
| `raas_2_period_windows.csv` | Two-second windows with labels from the marks, features, context counts and predictions. |
| `raas_2_service_annotations.csv` | TCP connections with their observed server name, device address and byte counts. |
| `raas_2_service_prefix20_10s.csv`, `raas_2_service_predictions.csv` | Connection features and predictions of the service models. |

Device mapping in capture C, by the same criterion as in capture B and in agreement with the operator's notes:

| Local UE address | Device | Execution |
|---|---|---|
| 12.1.1.133 | Crosscall Z5, Android 12 | first |
| 12.1.1.134 | Samsung S23 Ultra, Android 16 | second |
| 12.1.1.138 | Samsung S23 Ultra, Android 16 | third |
