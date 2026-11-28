"""Prepare canonical 32-feature .npz caches for external datasets into data/datasets/unified_v3_cache/.

Sources processed:
  - CICIoMT2024 (51 CICFlowMeter CSVs)
  - CICIoT2023 (30 raw PCAPs via backend.detection.pcap_extractor)
  - CICDDoS2019 (CSV-03-11.zip & CSV-01-12.zip CICFlowMeter-V3 CSVs)
  - IoT-23 (raw PCAPs + bro/conn.log.labeled)

AIT-LDSv2 (russellmitchell.zip) and CTU-13 are intentionally excluded here so
they remain 100% untouched for independent PCAP evaluation.
"""
from __future__ import annotations

from bisect import bisect_left
from collections import Counter
from concurrent.futures import ProcessPoolExecutor, as_completed
import logging
import os
from pathlib import Path
import sys
import time
import zipfile

import numpy as np
import pandas as pd

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from backend.config import CLASSES  # noqa: E402
from backend.detection.deduplication import canonical_feature_hashes  # noqa: E402
from backend.detection.features import extract_features_dataframe  # noqa: E402
from backend.detection.pcap_extractor import extract_pcap_flows  # noqa: E402

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger("cyberguard.prepare_caches")

EXT_ROOT = BASE_DIR / "data" / "datasets" / "external"
CACHE_DIR = BASE_DIR / "data" / "datasets" / "unified_v3_cache"
VALID_CLASSES = set(CLASSES)


def _save_npz(
    cache_file: Path,
    X: np.ndarray,
    y: np.ndarray,
    ts: np.ndarray,
) -> tuple[str, int, dict[str, int]]:
    if len(y) == 0:
        return cache_file.name, 0, {}
    order = np.argsort(ts, kind="mergesort")
    X_s = np.nan_to_num(X[order].astype(np.float32, copy=False), nan=0.0, posinf=0.0, neginf=0.0)
    y_s = y[order].astype("U24")
    ts_s = ts[order].astype(np.int64, copy=False)
    exact_h, near_h = canonical_feature_hashes(X_s)

    cache_file.parent.mkdir(parents=True, exist_ok=True)
    tmp = cache_file.with_suffix(".npz.tmp")
    with tmp.open("wb") as handle:
        np.savez_compressed(
            handle,
            X=X_s,
            y=y_s,
            timestamps=ts_s,
            row_hashes=np.asarray(exact_h, dtype=np.uint64),
            near_hashes=np.asarray(near_h, dtype=np.uint64),
        )
    tmp.replace(cache_file)
    return cache_file.name, len(y_s), dict(Counter(y_s.tolist()))


def _iomt_label_from_filename(name: str) -> str:
    low = name.lower()
    if low.startswith("benign"):
        return "Benign"
    if low.startswith("recon-"):
        return "PortScan"
    if "ddos" in low:
        return "DDoS"
    if "dos" in low:
        return "DoS"
    if "arp_spoofing" in low or "malformed" in low:
        return "__OOD_ONLY__"
    return "__IGNORE__"


def _process_ciciomt2024(csv_path: Path) -> tuple[str, int, dict[str, int]]:
    label = _iomt_label_from_filename(csv_path.name)
    if label == "__IGNORE__":
        return csv_path.name, 0, {}
    is_ood = label == "__OOD_ONLY__"
    out_name = f"{'ood_ciciomt2024' if is_ood else 'ciciomt2024'}__{csv_path.stem}.npz"
    cache_file = CACHE_DIR / out_name
    if cache_file.is_file():
        return cache_file.name, -1, {}

    max_rows = None if label in ("Benign", "PortScan") else 120_000
    X_parts, ts_parts = [], []
    total_seen = 0
    for chunk_idx, chunk in enumerate(
        pd.read_csv(csv_path, chunksize=200_000, low_memory=False, on_bad_lines="skip")
    ):
        chunk.columns = chunk.columns.str.strip()
        if "Timestamp" in chunk.columns:
            parsed = pd.to_datetime(chunk["Timestamp"], format="%d/%m/%Y %I:%M:%S %p", errors="coerce", utc=True)
            if parsed.isna().all():
                parsed = pd.to_datetime(chunk["Timestamp"], format="mixed", errors="coerce", utc=True)
            ts_ns = parsed.astype("int64").to_numpy()
        else:
            start_seq = chunk_idx * 200_000
            ts_ns = np.arange(start_seq, start_seq + len(chunk), dtype=np.int64)

        feat_df = chunk.drop(columns=["Label", "Timestamp", "Flow ID", "Src IP", "Dst IP"], errors="ignore")
        X_sub = extract_features_dataframe(feat_df)
        X_parts.append(X_sub)
        ts_parts.append(ts_ns)
        total_seen += len(chunk)
        if max_rows is not None and total_seen >= max_rows * 2:
            # Cap reading huge 2.7 GB SYN flood CSVs once enough chronological samples are gathered
            break

    if not X_parts:
        return cache_file.name, 0, {}
    X_all = np.concatenate(X_parts)
    ts_all = np.concatenate(ts_parts)
    if max_rows is not None and len(X_all) > max_rows:
        idx = np.linspace(0, len(X_all) - 1, max_rows, dtype=np.int64)
        X_all = X_all[idx]
        ts_all = ts_all[idx]

    lbl = csv_path.stem.split("_train")[0] if is_ood else label
    y_all = np.full(len(X_all), lbl, dtype="U24")
    return _save_npz(cache_file, X_all, y_all, ts_all)


def _ciciot2023_label(folder: str) -> tuple[str, int | None, set[str] | None]:
    if folder == "Benign_Final":
        return "Benign", 250_000, None
    if folder in {"Recon-PortScan", "Recon-OSScan", "Recon-PingSweep", "VulnerabilityScan"}:
        # Attacker scanner node in CICIoT2023 testbed
        return "PortScan", 250_000, {"192.168.137.178"}
    if folder == "Recon-HostDiscovery":
        return "PortScan", 250_000, {"192.168.137.35"}
    if folder.startswith("Mirai-"):
        return "Bot", 150_000, None
    if folder.startswith("DDoS-"):
        return "DDoS", 120_000, None
    if folder.startswith("DoS-"):
        return "DoS", 120_000, None
    if folder in {"DNS_Spoofing", "MITM-ArpSpoofing"}:
        return "__OOD_ONLY__", 100_000, None
    # WebAttack / DictionaryBruteForce / Backdoor_Malware PCAPs contain ~60-80%
    # unlabeled background IoT chatter; keep clean labeled datasets for those classes.
    return "__IGNORE__", None, None


def _process_ciciot2023_pcap(pcap_path: Path) -> tuple[str, int, dict[str, int]]:
    folder = pcap_path.parent.name
    label, max_flows, attacker_ips = _ciciot2023_label(folder)
    if label == "__IGNORE__":
        return pcap_path.name, 0, {}
    is_ood = label == "__OOD_ONLY__"
    out_name = f"{'ood_ciciot2023' if is_ood else 'ciciot2023'}__{folder}__{pcap_path.stem}.npz"
    cache_file = CACHE_DIR / out_name
    if cache_file.is_file():
        return cache_file.name, -1, {}

    X, ts_ns, flow_dicts, _stats = extract_pcap_flows(
        pcap_path, max_flows=max_flows, filter_lan_noise=True
    )
    if len(X) == 0:
        return cache_file.name, 0, {}
    if attacker_ips is not None:
        mask = np.asarray(
            [
                (fd.get("src_ip") in attacker_ips) or (fd.get("dst_ip") in attacker_ips)
                for fd in flow_dicts
            ],
            dtype=bool,
        )
        X = X[mask]
        ts_ns = ts_ns[mask]
        if len(X) == 0:
            return cache_file.name, 0, {}
    lbl = folder if is_ood else label
    y = np.full(len(X), lbl, dtype="U24")
    return _save_npz(cache_file, X, y, ts_ns)


def _normalize_cicddos_label(raw: str) -> str:
    s = str(raw).strip()
    low = s.lower()
    if low == "benign":
        return "Benign"
    if "webddos" in low:
        return "WebAttack"
    if any(k in low for k in ("drdos", "syn", "udp", "ldap", "mssql", "netbios", "portmap", "tftp", "ntp", "dns", "snmp", "ssdp")):
        return "DDoS"
    return "__IGNORE__"


def _process_cicddos2019_member(args: tuple[str, str]) -> tuple[str, int, dict[str, int]]:
    zip_str, member = args
    zip_path = Path(zip_str)
    stem = Path(member).stem
    tag = zip_path.stem.replace("-", "_")
    cache_file = CACHE_DIR / f"cicddos2019_{tag}__{stem}.npz"
    if cache_file.is_file():
        return cache_file.name, -1, {}

    X_parts, y_parts, ts_parts = [], [], []
    att_cap = 55_000
    att_collected = 0

    with zipfile.ZipFile(zip_path) as zf:
        with zf.open(member) as raw_f:
            for chunk_idx, chunk in enumerate(
                pd.read_csv(raw_f, chunksize=150_000, low_memory=False, on_bad_lines="skip")
            ):
                chunk.columns = chunk.columns.str.strip()
                if "Label" not in chunk.columns:
                    continue
                norm_y = chunk["Label"].astype(str).map(_normalize_cicddos_label)
                if "Timestamp" in chunk.columns:
                    parsed = pd.to_datetime(chunk["Timestamp"], format="mixed", errors="coerce", utc=True)
                    ts_all = parsed.astype("int64").to_numpy()
                else:
                    base = chunk_idx * 150_000
                    ts_all = np.arange(base, base + len(chunk), dtype=np.int64)

                # Always retain ALL Benign & WebAttack rows
                keep_all_mask = norm_y.isin(["Benign", "WebAttack"]).to_numpy()
                if keep_all_mask.any():
                    sub_b = chunk.loc[keep_all_mask]
                    feat_b = sub_b.drop(columns=["Label", "Timestamp", "Flow ID", "Source IP", "Destination IP", "Unnamed: 0"], errors="ignore")
                    X_parts.append(extract_features_dataframe(feat_b))
                    y_parts.append(norm_y.loc[keep_all_mask].to_numpy(dtype="U24"))
                    ts_parts.append(ts_all[keep_all_mask])

                # Sample DDoS rows chronologically up to att_cap
                if att_collected < att_cap:
                    ddos_mask = (norm_y == "DDoS").to_numpy()
                    if ddos_mask.any():
                        sub_d = chunk.loc[ddos_mask]
                        ts_d = ts_all[ddos_mask]
                        need = min(15_000, att_cap - att_collected, len(sub_d))
                        if len(sub_d) > need:
                            pick = np.linspace(0, len(sub_d) - 1, need, dtype=np.int64)
                            sub_d = sub_d.iloc[pick]
                            ts_d = ts_d[pick]
                        feat_d = sub_d.drop(columns=["Label", "Timestamp", "Flow ID", "Source IP", "Destination IP", "Unnamed: 0"], errors="ignore")
                        X_parts.append(extract_features_dataframe(feat_d))
                        y_parts.append(np.full(len(sub_d), "DDoS", dtype="U24"))
                        ts_parts.append(ts_d)
                        att_collected += len(sub_d)

                if att_collected >= att_cap and chunk_idx >= 5:
                    break

    if not X_parts:
        return cache_file.name, 0, {}
    X_all = np.concatenate(X_parts)
    y_all = np.concatenate(y_parts)
    ts_all = np.concatenate(ts_parts)
    return _save_npz(cache_file, X_all, y_all, ts_all)


def _map_iot23_label(label_str: str, detail_str: str) -> str:
    l_low = label_str.strip().lower()
    d_low = detail_str.strip().lower()
    if l_low == "benign":
        return "Benign"
    if "portscan" in d_low or "portscan" in l_low:
        return "PortScan"
    if "ddos" in d_low:
        return "DDoS"
    if "c&c" in d_low or "filedownload" in d_low:
        return "Infiltration"
    if any(k in d_low for k in ("okiru", "mirai", "attack", "torii")):
        return "Bot"
    return "__IGNORE__"


def _parse_iot23_conn_log(conn_path: Path) -> tuple[dict[tuple, str], dict[tuple, list[tuple[float, str]]]]:
    """Index IoT-23 conn.log.labeled by unordered 5-tuple."""
    proto_map = {"tcp": 6, "udp": 17, "icmp": 1}
    single_lbl: dict[tuple, str] = {}
    multi_lbl: dict[tuple, list[tuple[float, str]]] = {}

    with conn_path.open("r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            if not line or line[0] == "#":
                continue
            parts = line.rstrip("\r\n").split("\t")
            if len(parts) < 21:
                continue
            try:
                ts = float(parts[0])
                ip1, p1 = parts[2], int(parts[3])
                ip2, p2 = parts[4], int(parts[5])
                proto = proto_map.get(parts[6].lower(), 0)
            except (ValueError, IndexError):
                continue
            tail = parts[-1].split()
            if len(tail) >= 3:
                raw_lbl, raw_det = tail[1], tail[2]
            elif len(parts) >= 23:
                raw_lbl, raw_det = parts[21], parts[22]
            else:
                continue
            canon = _map_iot23_label(raw_lbl, raw_det)
            if canon == "__IGNORE__":
                continue
            ep1, ep2 = (ip1, p1), (ip2, p2)
            key = (ep1, ep2, proto) if ep1 <= ep2 else (ep2, ep1, proto)

            if key in multi_lbl:
                multi_lbl[key].append((ts, canon))
            elif key in single_lbl:
                if single_lbl[key] != canon:
                    prev = single_lbl.pop(key)
                    multi_lbl[key] = [(ts, prev), (ts, canon)]
            else:
                single_lbl[key] = canon

    for k in multi_lbl:
        multi_lbl[k].sort(key=lambda item: item[0])
    return single_lbl, multi_lbl


def _process_iot23_scenario(scen_dir: Path) -> tuple[str, int, dict[str, int]]:
    name = scen_dir.name
    cache_file = CACHE_DIR / f"iot23__{name}.npz"
    if cache_file.is_file():
        return cache_file.name, -1, {}

    is_honeypot = "Honeypot" in name
    conn_files = list(scen_dir.rglob("conn.log.labeled"))
    pcaps = sorted(scen_dir.rglob("*.pcap"))
    if not pcaps:
        return cache_file.name, 0, {}

    if is_honeypot:
        X_parts, ts_parts = [], []
        for pp in pcaps:
            X, ts_ns, _dicts, _stats = extract_pcap_flows(pp, max_flows=100_000)
            if len(X):
                X_parts.append(X)
                ts_parts.append(ts_ns)
        if not X_parts:
            return cache_file.name, 0, {}
        X_all = np.concatenate(X_parts)
        ts_all = np.concatenate(ts_parts)
        y_all = np.full(len(X_all), "Benign", dtype="U24")
        return _save_npz(cache_file, X_all, y_all, ts_all)

    if not conn_files:
        return cache_file.name, 0, {}

    single_lbl, multi_lbl = _parse_iot23_conn_log(conn_files[0])
    # Pick primary capture pcap (avoid tiny sub-pcaps unless only those exist)
    pcaps_sorted = sorted(pcaps, key=lambda p: p.stat().st_size, reverse=True)
    main_pcap = pcaps_sorted[0]

    X, ts_ns, flow_dicts, _stats = extract_pcap_flows(main_pcap, max_flows=220_000)
    if len(X) == 0:
        return cache_file.name, 0, {}

    keep_idx = []
    labels_out = []
    for i, fd in enumerate(flow_dicts):
        ep1 = (str(fd["src_ip"]), int(fd["src_port"]))
        ep2 = (str(fd["dst_ip"]), int(fd["dst_port"]))
        proto = int(fd.get("proto", 0))
        key = (ep1, ep2, proto) if ep1 <= ep2 else (ep2, ep1, proto)
        lbl = single_lbl.get(key)
        if lbl is None and key in multi_lbl:
            entries = multi_lbl[key]
            t_flow = float(fd.get("start_time", 0.0))
            pos = bisect_left(entries, (t_flow, ""))
            if pos == 0:
                lbl = entries[0][1]
            elif pos >= len(entries):
                lbl = entries[-1][1]
            else:
                lbl = entries[pos][1] if abs(entries[pos][0] - t_flow) < abs(entries[pos - 1][0] - t_flow) else entries[pos - 1][1]
        if lbl is not None and lbl in VALID_CLASSES:
            keep_idx.append(i)
            labels_out.append(lbl)

    if not keep_idx:
        return cache_file.name, 0, {}
    sel = np.asarray(keep_idx, dtype=np.int64)
    return _save_npz(cache_file, X[sel], np.asarray(labels_out, dtype="U24"), ts_ns[sel])


def main() -> None:
    t0 = time.perf_counter()
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    workers = min(6, max(2, (os.cpu_count() or 4) // 2))

    # 1. CICIoMT2024 CSVs
    iomt_csvs = sorted((EXT_ROOT / "ciciomt2024" / "CSVS").glob("*.csv"))
    log.info("Processing %d CICIoMT2024 CSVs with %d workers...", len(iomt_csvs), workers)
    with ProcessPoolExecutor(max_workers=workers) as pool:
        for fut in as_completed([pool.submit(_process_ciciomt2024, p) for p in iomt_csvs]):
            name, cnt, dist = fut.result()
            if cnt != -1:
                log.info("  [CICIoMT2024] %s -> %d rows %s", name, cnt, dist)

    # 2. CICIoT2023 raw PCAPs
    iot23_pcaps = sorted((EXT_ROOT / "ciciot2023" / "PCAP").rglob("*.pcap"))
    log.info("Processing %d CICIoT2023 PCAPs with %d workers...", len(iot23_pcaps), workers)
    with ProcessPoolExecutor(max_workers=workers) as pool:
        for fut in as_completed([pool.submit(_process_ciciot2023_pcap, p) for p in iot23_pcaps]):
            name, cnt, dist = fut.result()
            if cnt != -1:
                log.info("  [CICIoT2023] %s -> %d flows %s", name, cnt, dist)

    # 3. CICDDoS2019 CSVs inside zips
    ddos_tasks = []
    for zpath in sorted((EXT_ROOT / "cicddos2019" / "csvs").glob("*.zip")):
        with zipfile.ZipFile(zpath) as zf:
            for member in sorted(zf.namelist()):
                if member.endswith(".csv") and not Path(member).name.startswith("."):
                    ddos_tasks.append((str(zpath), member))
    log.info("Processing %d CICDDoS2019 CSVs with %d workers...", len(ddos_tasks), workers)
    with ProcessPoolExecutor(max_workers=workers) as pool:
        for fut in as_completed([pool.submit(_process_cicddos2019_member, item) for item in ddos_tasks]):
            name, cnt, dist = fut.result()
            if cnt != -1:
                log.info("  [CICDDoS2019] %s -> %d rows %s", name, cnt, dist)

    # 4. IoT-23 scenarios
    iot23_dirs = sorted(p for p in (EXT_ROOT / "iot23").iterdir() if p.is_dir())
    log.info("Processing %d IoT-23 scenarios with %d workers...", len(iot23_dirs), workers)
    with ProcessPoolExecutor(max_workers=workers) as pool:
        for fut in as_completed([pool.submit(_process_iot23_scenario, d) for d in iot23_dirs]):
            name, cnt, dist = fut.result()
            if cnt != -1:
                log.info("  [IoT-23] %s -> %d flows %s", name, cnt, dist)

    log.info("All external caches prepared in %.1fs at %s", time.perf_counter() - t0, CACHE_DIR)


if __name__ == "__main__":
    main()
