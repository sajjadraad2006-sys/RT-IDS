"""Prepare 100% PCAP-native 46-feature Track 3 (v4) .npz caches into data/datasets/unified_v4_cache/.

Strictly processes ONLY raw PCAP/PCAPNG captures through
``backend.detection.pcap_extractor.extract_pcap_flows(..., schema_version="v4")``
to eliminate legacy-CSV zero-fill artifact leakage and ensure zero
train/eval/live-sniffer feature skew.

Sources processed:
  - CICIoT2023 raw PCAPs (Benign_Final, Recon-*, Mirai-*, DDoS-*, DoS-*, OOD DNS_Spoofing & MITM-ArpSpoofing)
  - IoT-23 raw PCAPs + bro/conn.log.labeled
  - CTU-13 training scenarios (optional, when extracted under ctu13/extracted/{1..9};
    scenarios 10..13 and all of AIT-LDSv2 remain 100% untouched for independent evaluation)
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

import numpy as np

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from backend.config import CLASSES  # noqa: E402
from backend.detection.benchmark_labels import Ctu13BinetflowIndex  # noqa: E402
from backend.detection.deduplication import canonical_feature_hashes  # noqa: E402
from backend.detection.features import FEATURE_NAMES_V4  # noqa: E402
from backend.detection.pcap_extractor import extract_pcap_flows  # noqa: E402

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger("cyberguard.prepare_v4_caches")

EXT_ROOT = BASE_DIR / "data" / "datasets" / "external"
CACHE_DIR = BASE_DIR / "data" / "datasets" / "unified_v4_cache"
VALID_CLASSES = set(CLASSES)
CTU13_TRAIN_SCENARIOS = frozenset({"1", "2", "3", "4", "5", "6", "7", "8", "9"})


def _save_npz_v4(
    cache_file: Path,
    X: np.ndarray,
    y: np.ndarray,
    ts: np.ndarray,
) -> tuple[str, int, dict[str, int]]:
    if len(y) == 0:
        return cache_file.name, 0, {}
    order = np.argsort(ts, kind="mergesort")
    X_s = np.nan_to_num(X[order].astype(np.float32, copy=False), nan=0.0, posinf=0.0, neginf=0.0)
    if X_s.shape[1] != len(FEATURE_NAMES_V4):
        raise ValueError(f"Expected {len(FEATURE_NAMES_V4)} v4 features, got {X_s.shape[1]}")
    y_s = y[order].astype("U24")
    ts_s = ts[order].astype(np.int64, copy=False)
    exact_h, near_h = canonical_feature_hashes(X_s, feature_names=FEATURE_NAMES_V4)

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


def _ciciot2023_label(folder: str) -> tuple[str, int | None, set[str] | None]:
    if folder == "Benign_Final":
        return "Benign", 250_000, None
    if folder in {"Recon-PortScan", "Recon-OSScan", "Recon-PingSweep", "VulnerabilityScan"}:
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
        pcap_path,
        max_flows=max_flows,
        filter_lan_noise=True,
        schema_version="v4",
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
    return _save_npz_v4(cache_file, X, y, ts_ns)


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
            X, ts_ns, _dicts, _stats = extract_pcap_flows(pp, max_flows=100_000, schema_version="v4")
            if len(X):
                X_parts.append(X)
                ts_parts.append(ts_ns)
        if not X_parts:
            return cache_file.name, 0, {}
        X_all = np.concatenate(X_parts)
        ts_all = np.concatenate(ts_parts)
        y_all = np.full(len(X_all), "Benign", dtype="U24")
        return _save_npz_v4(cache_file, X_all, y_all, ts_all)

    if not conn_files:
        return cache_file.name, 0, {}

    single_lbl, multi_lbl = _parse_iot23_conn_log(conn_files[0])
    pcaps_sorted = sorted(pcaps, key=lambda p: p.stat().st_size, reverse=True)
    main_pcap = pcaps_sorted[0]

    X, ts_ns, flow_dicts, _stats = extract_pcap_flows(main_pcap, max_flows=220_000, schema_version="v4")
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
    return _save_npz_v4(cache_file, X[sel], np.asarray(labels_out, dtype="U24"), ts_ns[sel])


def _process_ctu13_scenario(scen_dir: Path) -> tuple[str, int, dict[str, int]]:
    scen_id = scen_dir.name
    if scen_id not in CTU13_TRAIN_SCENARIOS:
        return scen_id, 0, {}
    cache_file = CACHE_DIR / f"ctu13__{scen_id}.npz"
    if cache_file.is_file():
        return cache_file.name, -1, {}
    pcaps = sorted(scen_dir.glob("*.pcap"))
    binetflows = sorted(scen_dir.glob("*.binetflow"))
    if not pcaps or not binetflows:
        return cache_file.name, 0, {}

    idx = Ctu13BinetflowIndex(binetflows[0])
    X, ts_ns, flow_dicts, _stats = extract_pcap_flows(
        pcaps[0], max_flows=220_000, filter_lan_noise=True, schema_version="v4"
    )
    if len(X) == 0:
        return cache_file.name, 0, {}
    y = np.asarray(idx.label_batch(flow_dicts), dtype="U24")
    return _save_npz_v4(cache_file, X, y, ts_ns)


def main() -> None:
    t0 = time.perf_counter()
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    workers = min(6, max(2, (os.cpu_count() or 4) // 2))

    # 1. CICIoT2023 raw PCAPs (v4 46-feature schema)
    ciciot_pcaps = sorted((EXT_ROOT / "ciciot2023" / "PCAP").rglob("*.pcap"))
    log.info("Processing %d CICIoT2023 PCAPs (v4 46 features) with %d workers...", len(ciciot_pcaps), workers)
    with ProcessPoolExecutor(max_workers=workers) as pool:
        for fut in as_completed([pool.submit(_process_ciciot2023_pcap, p) for p in ciciot_pcaps]):
            name, cnt, dist = fut.result()
            if cnt != -1:
                log.info("  [CICIoT2023-v4] %s -> %d flows %s", name, cnt, dist)

    # 2. IoT-23 scenarios (v4 46-feature schema)
    iot23_dirs = sorted(p for p in (EXT_ROOT / "iot23").iterdir() if p.is_dir())
    log.info("Processing %d IoT-23 scenarios (v4 46 features) with %d workers...", len(iot23_dirs), workers)
    with ProcessPoolExecutor(max_workers=workers) as pool:
        for fut in as_completed([pool.submit(_process_iot23_scenario, d) for d in iot23_dirs]):
            name, cnt, dist = fut.result()
            if cnt != -1:
                log.info("  [IoT-23-v4] %s -> %d flows %s", name, cnt, dist)

    # 3. Extracted CTU-13 training scenarios (1..9 only; 10..13 remain untouched)
    ctu_root = EXT_ROOT / "ctu13" / "extracted" / "CTU-13-Dataset"
    if ctu_root.is_dir():
        ctu_dirs = sorted(p for p in ctu_root.iterdir() if p.is_dir() and p.name in CTU13_TRAIN_SCENARIOS)
        log.info("Processing %d CTU-13 training scenarios (v4 46 features)...", len(ctu_dirs))
        with ProcessPoolExecutor(max_workers=workers) as pool:
            for fut in as_completed([pool.submit(_process_ctu13_scenario, d) for d in ctu_dirs]):
                name, cnt, dist = fut.result()
                if cnt != -1:
                    log.info("  [CTU-13-v4] %s -> %d flows %s", name, cnt, dist)

    log.info("All v4 PCAP-native caches prepared in %.1fs at %s", time.perf_counter() - t0, CACHE_DIR)


if __name__ == "__main__":
    main()
