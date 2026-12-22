"""Real-Time Live Flow Worker & Pipeline Bridge.

Consumes flushed flow feature records from LiveFlowSniffer via a bounded,
thread-safe queue, batches them, executes DetectionPipeline v2, persists
generated alerts into SQLite, and maintains an in-memory alert stream for
real-time dashboard consumption.
"""
from __future__ import annotations

import collections
import json
import logging
import math
import os
import queue
import threading
import time
from typing import Any, Callable, Dict, List, Optional

from ..db.models import AlertRecord, SessionLocal
from ..detection.input_schema import FEATURE_SCHEMA_VERSION
from .pipeline import PIPELINE_VERSION, Alert, DetectionPipeline, PipelineStats
from .scan_correlator import ScanCorrelator

logger = logging.getLogger("cyberguard.detection.live_worker")


class LiveFlowWorker:
    """Worker thread that consumes flow records from a bounded queue and runs Pipeline v2."""

    def __init__(
        self,
        max_queue_size: int = 10000,
        batch_size: int = 50,
        flush_interval_sec: float = 0.5,
        pipeline_getter: Optional[Callable[[], DetectionPipeline]] = None,
        max_alerts_history: int = 200,
        scan_correlator: Optional[ScanCorrelator] = None,
    ):
        self.max_queue_size = max_queue_size
        self.batch_size = batch_size
        self.flush_interval_sec = flush_interval_sec
        self.pipeline_getter = pipeline_getter
        self.max_alerts_history = max_alerts_history
        self.scan_correlator = scan_correlator or ScanCorrelator()

        self.queue: queue.Queue[Dict[str, Any]] = queue.Queue(maxsize=max_queue_size)
        self.recent_alerts: collections.deque[Dict[str, Any]] = collections.deque(
            maxlen=max_alerts_history
        )
        self._lock = threading.Lock()

        # Telemetry & statistics
        self.total_enqueued = 0
        self.total_processed = 0
        self.total_alerts = 0
        self.total_dropped = 0
        self.last_processed_time: float = 0.0
        self._session_alert_cache: Dict[str, Tuple[str, float]] = {}

        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._ot_policy_cache: Optional[Any] = None
        self._ot_policy_mtime: float = -1.0

    def _get_ot_allowlist(self):
        from ..safety.ot_policy import DEFAULT_ALLOWLIST_PATH, OTAllowlistPolicy
        try:
            mtime = DEFAULT_ALLOWLIST_PATH.stat().st_mtime if DEFAULT_ALLOWLIST_PATH.exists() else 0.0
        except OSError:
            mtime = 0.0
        if self._ot_policy_cache is None or mtime != self._ot_policy_mtime:
            self._ot_policy_cache = OTAllowlistPolicy.load(DEFAULT_ALLOWLIST_PATH)
            self._ot_policy_mtime = mtime
        return self._ot_policy_cache

    def set_pipeline_getter(self, getter: Callable[[], DetectionPipeline]) -> None:
        """Set or update the pipeline resolver callable."""
        self.pipeline_getter = getter

    def enqueue_flow(self, flow_dict: Dict[str, float]) -> bool:
        """Enqueue a flushed flow record with backpressure dropping if full."""
        try:
            self.queue.put_nowait(flow_dict)
            with self._lock:
                self.total_enqueued += 1
            return True
        except queue.Full:
            with self._lock:
                self.total_dropped += 1
            if self.total_dropped % 100 == 1:
                logger.warning(
                    "Live flow queue full (%d items). Dropping flow to protect memory.",
                    self.queue.qsize(),
                )
            return False

    def start(self) -> None:
        """Start the background pipeline consumer thread."""
        with self._lock:
            if self._running:
                return
            self._running = True
            self._thread = threading.Thread(
                target=self._run_loop,
                daemon=True,
                name="CyberGuard-LiveFlowWorker",
            )
            self._thread.start()
        logger.info("Live flow pipeline worker started.")

    def stop(self, drain: bool = True) -> None:
        """Stop worker thread and optionally process remaining queued flows."""
        with self._lock:
            if not self._running:
                return
            self._running = False
            thread = self._thread

        if thread and thread.is_alive():
            thread.join(timeout=3.0)

        if drain:
            self._drain_remaining()

        logger.info("Live flow pipeline worker stopped.")

    def _drain_remaining(self) -> None:
        """Process any flows still buffered in the queue upon shutdown."""
        remaining: List[Dict[str, float]] = []
        while not self.queue.empty():
            try:
                remaining.append(self.queue.get_nowait())
            except queue.Empty:
                break

        if remaining and self.pipeline_getter:
            logger.info("Draining %d remaining flows from live queue...", len(remaining))
            try:
                pipe = self.pipeline_getter()
                for i in range(0, len(remaining), self.batch_size):
                    batch = remaining[i : i + self.batch_size]
                    self._process_batch_with_pipeline(pipe, batch)
            except Exception as exc:
                logger.error("Error during final queue drain: %s", exc)

    def _run_loop(self) -> None:
        """Main batch consumer loop."""
        batch: List[Dict[str, float]] = []
        last_flush = time.time()

        while self._running:
            try:
                timeout = max(0.05, self.flush_interval_sec - (time.time() - last_flush))
                flow = self.queue.get(timeout=timeout)
                batch.append(flow)
            except queue.Empty:
                pass

            now = time.time()
            should_flush = (
                len(batch) >= self.batch_size
                or (batch and (now - last_flush >= self.flush_interval_sec))
            )

            if should_flush:
                self._dispatch_batch(batch)
                batch = []
                last_flush = now

    def _dispatch_batch(self, batch: List[Dict[str, float]]) -> None:
        if not batch:
            return

        pipe = None
        if self.pipeline_getter:
            try:
                pipe = self.pipeline_getter()
            except Exception as exc:
                logger.error("Failed to acquire detection pipeline in live worker: %s", exc)
                return

        if not pipe:
            logger.warning("No detection pipeline available for live worker batch.")
            return

        self._process_batch_with_pipeline(pipe, batch)

    def _process_batch_with_pipeline(
        self, pipe: DetectionPipeline, batch: List[Dict[str, float]]
    ) -> List[Dict[str, Any]]:
        """Run batch through DetectionPipeline and persist any generated alerts."""
        if not batch:
            return []

        try:
            batch_results = pipe.detect_batch(batch)
        except Exception as exc:
            logger.error("Pipeline inference failed on live flow batch: %s", exc)
            return []

        try:
            if hasattr(pipe, "commit_stats"):
                batch_stats = PipelineStats()
                for res_alert in batch_results:
                    batch_stats.record(res_alert)
                pipe.commit_stats(batch_stats)
        except Exception as exc:
            logger.debug("Failed to commit live worker batch stats to pipeline: %s", exc)

        generated_alerts: List[Dict[str, Any]] = []
        persist_records: List[AlertRecord] = []
        now = time.time()

        for alert, flow_input in zip(batch_results, batch):
            alert = self.scan_correlator.correlate_alert(alert, flow_input, timestamp=now)
            ot_policy = self._get_ot_allowlist()
            if ot_policy is not None and ot_policy.enabled:
                pol_hits = ot_policy.evaluate_flow(flow_input)
                if pol_hits:
                    top = pol_hits[0]
                    top_meta = top.get("alert", {}).get("metadata", {})
                    techs = list(top_meta.get("mitre_technique_id", []))
                    sev = str(top.get("cyberguard_ot", {}).get("severity", "critical"))
                    viol = str(top.get("cyberguard_ot", {}).get("violation", "OT_ALLOWLIST_VIOLATION"))
                    alert = Alert(
                        severity=sev,
                        type=viol,
                        confidence=1.0,
                        anomaly_score=max(float(alert.anomaly_score or 0.0), 10.0),
                        stage="ot_allowlist",
                        route="known_attack",
                        mitre_techniques=techs or list(alert.mitre_techniques or []),
                        evidence={
                            **(alert.evidence if isinstance(alert.evidence, dict) else {}),
                            "ot_allowlist_violations": [h["alert"]["signature"] for h in pol_hits],
                        },
                    )
            if alert.route == "benign":
                continue

            # Suppress unknown_anomaly_review alerts on confident benign live flows
            if alert.route == "unknown_anomaly_review":
                clf_ev = alert.evidence.get("classifier", {}) if isinstance(alert.evidence, dict) else {}
                clf_lbl = str(clf_ev.get("label", "")).lower()
                clf_conf = float(alert.confidence or clf_ev.get("confidence", 0.0) or 0.0)
                raw_dp = flow_input.get("dst_port") or flow_input.get("Destination Port") or 0
                try:
                    dp = int(float(raw_dp))
                except (ValueError, TypeError):
                    dp = 0
                if clf_lbl == "benign" and (clf_conf >= 0.80 or dp in (80, 443, 53, 8080, 8443)):
                    logger.debug("Suppressed benign live unknown_anomaly_review (port=%d, conf=%.3f)", dp, clf_conf)
                    continue

            session_id = str(flow_input.get("session_id", ""))
            is_interim = bool(flow_input.get("is_interim", 0.0))

            # Deduplication: suppress duplicate alerts of same type for the same session within 15 seconds
            if session_id:
                with self._lock:
                    last_alert = self._session_alert_cache.get(session_id)
                    if last_alert:
                        last_type, last_time = last_alert
                        if last_type == alert.type and (now - last_time) < 15.0:
                            logger.debug("Deduplicated repeated alert '%s' for session %s (is_interim=%s)", alert.type, session_id, is_interim)
                            continue
                    self._session_alert_cache[session_id] = (alert.type, now)
                    if len(self._session_alert_cache) > 10000:
                        oldest = list(self._session_alert_cache.keys())[:2000]
                        for k in oldest:
                            self._session_alert_cache.pop(k, None)

            src_ip = str(flow_input.get("src_ip", "")).strip()
            dst_ip = str(flow_input.get("dst_ip", "")).strip()
            src_port = flow_input.get("src_port")
            dst_port = flow_input.get("dst_port")
            proto_val = flow_input.get("proto") or flow_input.get("protocol") or "TCP"

            dp_int = None
            try:
                raw_dp = dst_port if dst_port is not None else flow_input.get("Destination Port")
                if raw_dp is not None and str(raw_dp).strip():
                    dp_cand = int(float(str(raw_dp).strip()))
                    if 1 <= dp_cand <= 65535:
                        dp_int = dp_cand
            except (TypeError, ValueError):
                dp_int = None

            from ..safety.formal_verifier import ICS_OT_PORTS
            is_ot_port = bool(
                float(flow_input.get("is_ics_ot_port", 0.0) or 0.0) >= 0.5
                or (dp_int in ICS_OT_PORTS if dp_int is not None else False)
            )
            try:
                phys_res = max(0.0, float(flow_input.get("physical_residual_score", 0.0) or 0.0))
            except (TypeError, ValueError):
                phys_res = 0.0
            try:
                phys_conf = max(0.0, min(1.0, float(flow_input.get("actuation_safety_conflict", 0.0) or 0.0)))
            except (TypeError, ValueError):
                phys_conf = 0.0

            alert_id = int(now * 1000) + len(generated_alerts)
            alert_dict = alert.to_dict()
            alert_dict["id"] = alert_id
            alert_dict["created_at"] = now
            alert_dict["source"] = "live_stream"
            alert_dict["source_file"] = "live://sniffer"
            alert_dict["is_interim"] = is_interim
            alert_dict["session_id"] = session_id
            alert_dict["src_ip"] = src_ip
            alert_dict["dst_ip"] = dst_ip
            alert_dict["src_port"] = int(src_port) if src_port is not None else None
            alert_dict["dst_port"] = int(dst_port) if dst_port is not None else None
            alert_dict["proto"] = str(proto_val)
            alert_dict["is_ics_ot_port"] = is_ot_port
            alert_dict["physical_residual_score"] = phys_res
            alert_dict["actuation_safety_conflict"] = phys_conf
            generated_alerts.append(alert_dict)

            executed_action = "none"
            rollback_token = None
            explanation = ""

            # Wire autonomous containment actuators ONLY to confirmed known attacks with high confidence
            should_auto_contain = (
                src_ip
                and src_ip not in ("127.0.0.1", "0.0.0.0", "localhost")
                and alert.route == "known_attack"
                and alert.severity in ("high", "critical")
                and float(alert.confidence or 0.0) >= 0.85
            )

            if should_auto_contain:
                try:
                    from ..actuators.router import default_router
                    exec_mode = os.getenv("CG_ACTIVE_DEFENSE_MODE", "simulation").lower()
                    art = alert.evidence.get("artifact", {}) if isinstance(alert.evidence.get("artifact"), dict) else {}
                    is_model_approved = bool(alert.evidence.get("production_approved") or art.get("production_approved", False))
                    allow_eval_enforce = os.getenv("CG_ALLOW_EVALUATION_ENFORCEMENT", "false").lower() in ("true", "1")

                    # Gate enforcement mode strictly on production-approved models
                    if exec_mode == "enforcement" and not is_model_approved and not allow_eval_enforce:
                        executed_action = "blocked_by_policy:block_ip"
                        rollback_token = None
                        explanation = (
                            f"Autonomous Active Defense: live containment refused because active serving model "
                            f"is evaluation-only (production_approved: false)"
                        )
                        logger.warning(explanation)
                    else:
                        ttl_sec = int(os.getenv("CG_CONTAINMENT_TTL_SECONDS", "3600"))
                        # Two-Person Rule: live enforcement requires an independent
                        # operator approver (CG_LIVE_APPROVER_ID) distinct from the worker;
                        # dry-run simulation proceeds without dual human approval.
                        approver_id = os.getenv("CG_LIVE_APPROVER_ID", "").strip()
                        cps_action_params: Dict[str, Any] = {
                            "reason": f"Real-time autonomous containment for {alert.type} ({alert.confidence * 100:.1f}%)",
                            "severity": alert.severity,
                            "confidence": float(alert.confidence or 0.90),
                            "ttl_seconds": ttl_sec,
                            "initiator_id": "system:live_flow_worker",
                            "approver_id": approver_id,
                            "is_ics_ot_port": is_ot_port,
                            "physical_residual_score": phys_res,
                            "actuation_safety_conflict": phys_conf,
                        }
                        if dp_int is not None:
                            cps_action_params["port"] = dp_int
                        if is_ot_port or phys_res > 0.0 or phys_conf > 0.0:
                            cps_action_params["asset_role"] = str(flow_input.get("asset_role") or "plc")
                        for opt_bool in ("emergency_interlock_active", "safe_fallback_verified"):
                            if opt_bool in flow_input:
                                cps_action_params[opt_bool] = bool(flow_input.get(opt_bool))

                        act_res = default_router.execute_action(
                            action="block_ip",
                            target=src_ip,
                            params=cps_action_params,
                            mode=exec_mode,
                        )
                        if act_res.success:
                            if act_res.simulated:
                                executed_action = f"simulated:{act_res.action}"
                                explanation = f"Autonomous Active Defense: simulated {act_res.action} against {src_ip} (Verified Token: {act_res.rollback_token})"
                            else:
                                executed_action = f"executed:{act_res.action}"
                                explanation = f"Autonomous Active Defense: executed live {act_res.action} against {src_ip} (Rollback Token: {act_res.rollback_token}, TTL: {ttl_sec}s)"
                            rollback_token = act_res.rollback_token
                        else:
                            executed_action = f"blocked_by_policy:{act_res.action}"
                            rollback_token = None
                            explanation = f"Autonomous Active Defense: containment rejected by policy for {src_ip} ({act_res.error})"
                        logger.info("Autonomous containment disposition for %s: action=%s (success=%s, token=%s)", src_ip, executed_action, act_res.success, rollback_token)
                except Exception as act_exc:
                    logger.debug("Autonomous containment dispatch skipped: %s", act_exc)

            alert_dict["executed_action"] = executed_action
            alert_dict["rollback_token"] = rollback_token
            alert_dict["explanation"] = explanation

            evidence_payload = {
                **alert.evidence,
                "feature_evidence": alert.feature_evidence,
                "artifact_version": alert.artifact_pipeline_version,
                "source": "live_flow_sniffer",
                "feature_schema_version": FEATURE_SCHEMA_VERSION,
                "is_interim": is_interim,
                "session_id": session_id,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": src_port,
                "dst_port": dst_port,
                "proto": proto_val,
                "is_ics_ot_port": is_ot_port,
                "physical_residual_score": phys_res,
                "actuation_safety_conflict": phys_conf,
                "executed_action": executed_action,
                "rollback_token": rollback_token,
            }

            schema_payload = {
                "detected_input_profile": "live_flow_sniffer",
                "feature_coverage_percentage": 100.0,
            }

            raw_anomaly = float(alert.anomaly_score or 0.0)
            if math.isfinite(raw_anomaly) and raw_anomaly > 10.0:
                calibrated_anomaly = round(min(9.99, 1.0 + math.log10(max(1.0, raw_anomaly)) * 0.75), 3)
            else:
                calibrated_anomaly = round(max(0.0, raw_anomaly), 3)

            cleaned_top_features = []
            for item in (alert.top_features or []):
                if isinstance(item, (list, tuple)) and len(item) == 2:
                    feat_name, feat_val = item
                    if isinstance(feat_val, (int, float)) and math.isfinite(feat_val):
                        cleaned_top_features.append([feat_name, min(15.0, max(0.0, float(feat_val)))])
                    else:
                        cleaned_top_features.append(list(item))
                else:
                    cleaned_top_features.append(item)

            flow_summary = {
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": src_port,
                "dst_port": dst_port,
                "proto": proto_val,
                "is_ics_ot_port": is_ot_port,
                "physical_residual_score": phys_res,
                "actuation_safety_conflict": phys_conf,
                "executed_action": executed_action,
                "rollback_token": rollback_token,
            }

            record_kwargs: Dict[str, Any] = {
                "created_at": now,
                "severity": alert.severity,
                "type": alert.type,
                "confidence": alert.confidence,
                "anomaly_score": calibrated_anomaly,
                "stage": alert.stage,
                "mitre_techniques": json.dumps(alert.mitre_techniques),
                "latency_ms": alert.latency_ms,
                "source_file": "live://sniffer",
                "flow_json": json.dumps(flow_summary),
                "top_features": json.dumps(cleaned_top_features),
                "explanation": explanation,
            }

            for key, val in {
                "route": alert.route,
                "pipeline_version": PIPELINE_VERSION,
                "evidence_json": json.dumps(evidence_payload, sort_keys=True),
                "input_schema_json": json.dumps(schema_payload, sort_keys=True),
            }.items():
                if hasattr(AlertRecord, key):
                    record_kwargs[key] = val

            persist_records.append(AlertRecord(**record_kwargs))

        if persist_records:
            try:
                with SessionLocal() as db_session:
                    db_session.add_all(persist_records)
                    db_session.commit()
                    for rec, ad in zip(persist_records, generated_alerts):
                        if getattr(rec, "id", None):
                            ad["id"] = rec.id
            except Exception as exc:
                logger.error("Failed to commit live alert records to database: %s", exc)

        with self._lock:
            self.total_processed += len(batch)
            self.total_alerts += len(generated_alerts)
            self.last_processed_time = now
            for alert_dict in generated_alerts:
                self.recent_alerts.append(alert_dict)

        return generated_alerts

    def get_status(self) -> Dict[str, Any]:
        """Return runtime queue and processing statistics."""
        with self._lock:
            return {
                "is_running": self._running,
                "queue_size": self.queue.qsize(),
                "max_queue_size": self.max_queue_size,
                "total_enqueued": self.total_enqueued,
                "total_processed": self.total_processed,
                "total_alerts": self.total_alerts,
                "total_dropped": self.total_dropped,
                "last_processed_time": self.last_processed_time,
            }

    def get_recent_alerts(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Return recent generated alerts in reverse chronological order."""
        with self._lock:
            alerts = list(self.recent_alerts)
        return alerts[-limit:][::-1]

    def process_flows(self, flows: List[Dict[str, float]], pipe: Optional[Any] = None) -> List[Dict[str, Any]]:
        """Synchronously process flows through the detection pipeline and autonomous response loop."""
        if not flows:
            return []
        pipeline = pipe
        if pipeline is None and self.pipeline_getter:
            try:
                pipeline = self.pipeline_getter()
            except Exception:
                pipeline = None
        if pipeline is None:
            logger.warning("No detection pipeline provided to process_flows.")
            return []
        return self._process_batch_with_pipeline(pipeline, flows)


# Default global instance
default_live_worker = LiveFlowWorker()
