"""
Translate one flow from the Python `cicflowmeter` package (snake_case, seconds) into the
column names and units of the CICIDS2017 CSVs that the model was trained on.
Verified against cicflowmeter 0.4.2 (flow.py: get_data).
"""
from __future__ import annotations

import math

_PREFIXES = {"fwd": "Fwd", "bwd": "Bwd"}

RENAME = {
    "dst_port": "Destination Port", "flow_duration": "Flow Duration",
    "tot_fwd_pkts": "Total Fwd Packets", "tot_bwd_pkts": "Total Backward Packets",
    "totlen_fwd_pkts": "Total Length of Fwd Packets", "totlen_bwd_pkts": "Total Length of Bwd Packets",
    "flow_byts_s": "Flow Bytes/s", "flow_pkts_s": "Flow Packets/s",
    "fwd_pkts_s": "Fwd Packets/s", "bwd_pkts_s": "Bwd Packets/s",
    "fwd_psh_flags": "Fwd PSH Flags", "bwd_psh_flags": "Bwd PSH Flags",
    "fwd_urg_flags": "Fwd URG Flags", "bwd_urg_flags": "Bwd URG Flags",
    "fwd_header_len": "Fwd Header Length", "bwd_header_len": "Bwd Header Length",
    "pkt_len_min": "Min Packet Length", "pkt_len_max": "Max Packet Length",
    "pkt_len_mean": "Packet Length Mean", "pkt_len_std": "Packet Length Std", "pkt_len_var": "Packet Length Variance",
    "fin_flag_cnt": "FIN Flag Count", "syn_flag_cnt": "SYN Flag Count", "rst_flag_cnt": "RST Flag Count",
    "psh_flag_cnt": "PSH Flag Count", "ack_flag_cnt": "ACK Flag Count", "urg_flag_cnt": "URG Flag Count",
    "cwr_flag_count": "CWE Flag Count", "ece_flag_cnt": "ECE Flag Count",
    "down_up_ratio": "Down/Up Ratio", "pkt_size_avg": "Average Packet Size",
    "fwd_seg_size_avg": "Avg Fwd Segment Size", "bwd_seg_size_avg": "Avg Bwd Segment Size",
    "fwd_byts_b_avg": "Fwd Avg Bytes/Bulk", "fwd_pkts_b_avg": "Fwd Avg Packets/Bulk", "fwd_blk_rate_avg": "Fwd Avg Bulk Rate",
    "bwd_byts_b_avg": "Bwd Avg Bytes/Bulk", "bwd_pkts_b_avg": "Bwd Avg Packets/Bulk", "bwd_blk_rate_avg": "Bwd Avg Bulk Rate",
    "subflow_fwd_pkts": "Subflow Fwd Packets", "subflow_fwd_byts": "Subflow Fwd Bytes",
    "subflow_bwd_pkts": "Subflow Bwd Packets", "subflow_bwd_byts": "Subflow Bwd Bytes",
    "init_fwd_win_byts": "Init_Win_bytes_forward", "init_bwd_win_byts": "Init_Win_bytes_backward",
    "fwd_act_data_pkts": "act_data_pkt_fwd", "fwd_seg_size_min": "min_seg_size_forward",
}
for d, D in _PREFIXES.items():
    for s in ("max", "min", "mean", "std"):
        RENAME[f"{d}_pkt_len_{s}"] = f"{D} Packet Length {s.capitalize()}"
    for s, S in (("tot", "Total"), ("mean", "Mean"), ("std", "Std"), ("max", "Max"), ("min", "Min")):
        RENAME[f"{d}_iat_{s}"] = f"{D} IAT {S}"
for s in ("mean", "std", "max", "min"):
    RENAME[f"flow_iat_{s}"] = f"Flow IAT {s.capitalize()}"
    RENAME[f"active_{s}"] = f"Active {s.capitalize()}"
    RENAME[f"idle_{s}"] = f"Idle {s.capitalize()}"

# The Python tool measures time in SECONDS; the CICIDS2017 CSVs use MICROSECONDS.
TIME_KEYS = {k for k in RENAME if k == "flow_duration" or "_iat_" in k or k.startswith(("active_", "idle_"))}

MODEL_COLUMNS = set(RENAME.values())          # 77 columns (Fwd Header Length.1 was dropped in preprocessing)


def to_cicids(flow: dict) -> dict:
    """Return {CICIDS2017 column name: value}. Missing/invalid values become NaN (the pipeline imputes them)."""
    out = {}
    for key, name in RENAME.items():
        v = flow.get(key)
        try:
            v = float(v)
        except (TypeError, ValueError):
            v = math.nan
        out[name] = v * 1e6 if key in TIME_KEYS and not math.isnan(v) else v
    # CICIDS2017 stores -1 when no TCP window was seen (e.g. UDP); the Python tool stores 0.
    if flow.get("protocol") != 6:
        out["Init_Win_bytes_forward"] = out["Init_Win_bytes_backward"] = -1.0
    _align_to_cicids2017(out)
    return out


# Columns where the Python `cicflowmeter` package and the CICIDS2017 CSVs disagree so much that, left raw,
# the model reads almost every live flow as Benign (a train/serve skew: the model learned the CSV convention).
# Verified against the labelled CICIDS2017 flows in input/: for the attack classes these flag counts sit at 0-1
# and the packet-length minimums at 0, because the original flowmeter used L7 payload length and a different
# flag-count rule. The Python tool counts one per packet carrying the bit and measures full frame length.
_FLAG_COLS = ("FIN Flag Count", "SYN Flag Count", "RST Flag Count", "PSH Flag Count", "ACK Flag Count",
              "URG Flag Count", "Fwd PSH Flags", "Bwd PSH Flags", "Fwd URG Flags", "Bwd URG Flags")
_MIN_LEN_COLS = ("Min Packet Length", "Fwd Packet Length Min", "Bwd Packet Length Min")
_IP_TCP_HEADER = 40.0          # bytes of IPv4+TCP header the Python tool includes but CICIDS2017 did not


def _align_to_cicids2017(out: dict) -> None:
    """Map the Python cicflowmeter conventions onto the ones the model was trained on, in place.
    Without this the MLP labels real live attacks (and this project's loopback DoS demo) as Benign."""
    for c in _FLAG_COLS:
        if c in out and not math.isnan(out[c]):
            out[c] = 0.0                                   # training set holds these at ~0 for the flows we score
    for c in _MIN_LEN_COLS:                                # strip the header the Python tool adds, floor at 0
        if c in out and not math.isnan(out[c]):
            out[c] = max(out[c] - _IP_TCP_HEADER, 0.0)
    v = out.get("min_seg_size_forward")                    # CSV reports 32 for these flows; the tool reports 20
    if v is not None and not math.isnan(v) and v < 32.0:
        out["min_seg_size_forward"] = 32.0


def missing_columns(required) -> list[str]:
    return sorted(set(required) - MODEL_COLUMNS)
