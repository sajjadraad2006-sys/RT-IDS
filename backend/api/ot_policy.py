"""API Router for Zero-Training-Data OT/ICS Suricata Rules & Deterministic Allowlist."""
from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Any, Dict, List

from fastapi import APIRouter, Depends, HTTPException, Query, Request, UploadFile
from pydantic import BaseModel, Field

from ..auth import Role, User, require_role
from ..config import MAX_UPLOAD_MB
from ..limiter import limiter
from ..safety.ot_policy import (
    DEFAULT_ALLOWLIST_PATH,
    DEFAULT_RULES_PATH,
    OTAllowlistPolicy,
    OTSignatureMatcher,
    scan_pcap_with_ot_policy,
)

router = APIRouter(prefix="/api/ot-policy", tags=["ot-policy"])


class OTAssetPolicyPayload(BaseModel):
    ip: str = Field(..., min_length=7, max_length=64)
    name: str = Field(default="", max_length=128)
    role: str = Field(default="plc", max_length=32)
    allowed_ports: List[int] = Field(default_factory=list)
    allowed_clients: List[str] = Field(default_factory=list)
    allowed_write_clients: List[str] = Field(default_factory=list)
    allowed_control_clients: List[str] = Field(default_factory=list)
    allowed_fcs_by_client: Dict[str, List[int]] = Field(default_factory=dict)


class OTAllowlistUpdateRequest(BaseModel):
    enabled: bool = True
    default_deny_unknown_clients: bool = True
    assets: List[OTAssetPolicyPayload] = Field(default_factory=list)


class OTFlowCheckRequest(BaseModel):
    src_ip: str = Field(..., min_length=1, max_length=64)
    dst_ip: str = Field(..., min_length=1, max_length=64)
    src_port: int = Field(default=0, ge=0, le=65535)
    dst_port: int = Field(default=0, ge=0, le=65535)
    proto: str = Field(default="TCP", max_length=16)
    ics_write_vs_read_ratio: float = Field(default=0.0, ge=0.0, le=1.0)


@router.get("/rules")
def list_ot_rules() -> Dict[str, Any]:
    """List loaded CyberGuard Suricata OT/ICS & HMI rules (zero training data required)."""
    matcher = OTSignatureMatcher(DEFAULT_RULES_PATH)
    rules = [r.to_dict() for _, r in sorted(matcher.rules.items())]
    return {
        "rules_file": str(DEFAULT_RULES_PATH),
        "count": len(rules),
        "rules": rules,
    }


@router.get("/allowlist")
def get_ot_allowlist() -> Dict[str, Any]:
    """Return the active deterministic OT/ICS allowlist policy."""
    return OTAllowlistPolicy.load(DEFAULT_ALLOWLIST_PATH).to_dict()


@router.post("/allowlist")
def update_ot_allowlist(
    payload: OTAllowlistUpdateRequest,
    _user: User = Depends(require_role(Role.ADMIN)),
) -> Dict[str, Any]:
    """Save and activate a deterministic OT/ICS allowlist policy (Admin only)."""
    policy = OTAllowlistPolicy.from_dict(payload.model_dump())
    saved_path = policy.save(DEFAULT_ALLOWLIST_PATH)
    return {"saved_to": str(saved_path), "policy": policy.to_dict()}


@router.post("/check-flow")
def check_flow_against_allowlist(payload: OTFlowCheckRequest) -> Dict[str, Any]:
    """Evaluate a single flow record against the active deterministic OT allowlist."""
    policy = OTAllowlistPolicy.load(DEFAULT_ALLOWLIST_PATH)
    violations = policy.evaluate_flow(payload.model_dump())
    return {
        "allowlist_enabled": policy.enabled,
        "violation_count": len(violations),
        "violations": violations,
    }


@router.post("/scan-pcap")
@limiter.limit("10/minute")
async def scan_uploaded_pcap(
    request: Request,
    file: UploadFile,
    max_packets: int = Query(default=50000, ge=1, le=200000),
    use_allowlist: bool = Query(default=True),
) -> Dict[str, Any]:
    """Scan an uploaded .pcap/.pcapng with zero-data OT Suricata signatures + allowlist."""
    fname = (file.filename or "capture.pcap").lower()
    if not fname.endswith((".pcap", ".pcapng")):
        raise HTTPException(status_code=400, detail="Only .pcap and .pcapng files are supported")

    max_bytes = MAX_UPLOAD_MB * 1024 * 1024
    raw = await file.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise HTTPException(status_code=413, detail=f"Upload exceeds {MAX_UPLOAD_MB} MB limit")

    policy = OTAllowlistPolicy.load(DEFAULT_ALLOWLIST_PATH) if use_allowlist else None
    suffix = ".pcapng" if fname.endswith(".pcapng") else ".pcap"
    with tempfile.NamedTemporaryFile(suffix=suffix, delete=False) as tmp:
        tmp.write(raw)
        tmp_path = Path(tmp.name)
    try:
        result = scan_pcap_with_ot_policy(
            tmp_path,
            allowlist=policy,
            matcher=OTSignatureMatcher(DEFAULT_RULES_PATH),
            max_packets=max_packets,
        )
        result["pcap"] = file.filename or "capture.pcap"
        return result
    finally:
        tmp_path.unlink(missing_ok=True)
