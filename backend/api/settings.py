"""Settings + model management endpoints.
API keys are write-only over the API: stored encrypted, never returned.
"""
from __future__ import annotations
from typing import Literal
from fastapi import APIRouter, Request
from pydantic import BaseModel, Field, field_validator
from ..db.models import Setting
from ..llm.provider import get_provider
from ..limiter import limiter
from ..security import safe_llm_url, validate_llm_url

router = APIRouter(prefix="/api/settings", tags=["settings"])

MODEL_CATALOG = {
    "foundation-sec": {
        "label": "Foundation-Sec-8B (Reasoning)",
        "file": "Foundation-Sec-8B-Instruct.Q4_K_M.gguf",
        "size_gb": 4.9, "publisher": "Cisco Foundation AI",
        "vram_gb": 5.6, "focus": "Security reasoning, threat intel",
    },
    "redsage": {
        "label": "RedSage-8B (Qwen3-Instruct)",
        "file": "RedSage-Qwen3-8B-Ins.Q4_K_M.gguf",
        "size_gb": 5.1, "publisher": "Khalifa University",
        "vram_gb": 5.8, "focus": "Offensive/defensive security Q&A",
    },
}


class ProviderUpdate(BaseModel):
    llm_provider: Literal["local", "api"]
    llama_url: str | None = Field(default=None, max_length=2048)
    local_model: str | None = Field(default=None, max_length=128, pattern=r"^[A-Za-z0-9._-]+$")
    api_base_url: str | None = Field(default=None, max_length=2048)
    api_model: str | None = Field(default=None, max_length=128, pattern=r"^[A-Za-z0-9._:/-]+$")
    api_key: str | None = Field(default=None, max_length=4096)
    active_defense_enabled: bool | None = None
    active_defense_mode: Literal["simulation", "enforcement"] | None = None
    allowlist_ips: str | None = None

    @field_validator("llama_url")
    @classmethod
    def validate_local_url(cls, value: str | None) -> str | None:
        return validate_llm_url(value, local=True) if value else value

    @field_validator("api_base_url")
    @classmethod
    def validate_api_url(cls, value: str | None) -> str | None:
        return validate_llm_url(value, local=False) if value else value


@router.get("")
def get_settings() -> dict:
    return {
        "llm_provider": Setting.get("llm_provider", "local"),
        "llama_url": safe_llm_url(
            Setting.get("llama_url", "http://127.0.0.1:8080"),
            "http://127.0.0.1:8080", local=True,
        ),
        "local_model": Setting.get("local_model", "foundation-sec"),
        "api_base_url": safe_llm_url(
            Setting.get("api_base_url", "https://api.deepseek.com/v1"),
            "https://api.deepseek.com/v1", local=False,
        ),
        "api_model": Setting.get("api_model", "deepseek-chat"),
        "api_key_set": bool(Setting.get("api_key", "")),
        "active_defense_enabled": Setting.get("active_defense_enabled", "false") == "true",
        "active_defense_mode": Setting.get("active_defense_mode", "simulation"),
        "allowlist_ips": Setting.get("allowlist_ips", ""),
        "models": MODEL_CATALOG,
    }


@router.post("")
@limiter.limit("10/minute")
def update_settings(request: Request, u: ProviderUpdate) -> dict:
    from ..auth import get_current_user, Role
    from fastapi import HTTPException
    user = get_current_user(request)
    if user.role != Role.ADMIN:
        raise HTTPException(403, "Permission denied: modifying system settings requires ADMIN privileges")
    Setting.set("llm_provider", u.llm_provider)
    if u.llama_url is not None:
        Setting.set("llama_url", u.llama_url)
    if u.local_model is not None:
        Setting.set("local_model", u.local_model)
    if u.api_base_url is not None:
        Setting.set("api_base_url", u.api_base_url)
    if u.api_model is not None:
        Setting.set("api_model", u.api_model)
    if u.api_key:
        Setting.set("api_key", u.api_key, encrypt=True)
    if u.active_defense_enabled is not None:
        Setting.set("active_defense_enabled", "true" if u.active_defense_enabled else "false")
    if u.active_defense_mode is not None:
        Setting.set("active_defense_mode", u.active_defense_mode)
    if u.allowlist_ips is not None:
        Setting.set("allowlist_ips", u.allowlist_ips)
    return {"ok": True}



@router.get("/provider/health")
async def provider_health(request: Request) -> dict:
    provider = get_provider({
        "llm_provider": Setting.get("llm_provider", "local"),
        "llama_url": safe_llm_url(
            Setting.get("llama_url", "http://127.0.0.1:8080"),
            "http://127.0.0.1:8080", local=True,
        ),
        "local_model": Setting.get("local_model", "foundation-sec"),
        "api_base_url": safe_llm_url(
            Setting.get("api_base_url", "https://api.deepseek.com/v1"),
            "https://api.deepseek.com/v1", local=False,
        ),
        "api_model": Setting.get("api_model", ""),
        "api_key": Setting.get("api_key", ""),
    })
    health = await provider.health()
    health["provider"] = provider.name
    return health


@router.get("/system/telemetry")
async def system_telemetry() -> dict:
    """Return real host telemetry: probed GPU VRAM, host RAM/CPU, and provider reachability."""
    import psutil
    import subprocess

    vm = psutil.virtual_memory()
    ram_data = {
        "total_gb": round(vm.total / (1024**3), 1),
        "used_gb": round(vm.used / (1024**3), 1),
        "free_gb": round(vm.available / (1024**3), 1),
        "percent": vm.percent,
    }

    gpu_data = {
        "available": False,
        "name": None,
        "total_mb": None,
        "used_mb": None,
        "free_mb": None,
        "percent": None,
        "utilization_percent": None,
        "backend": None,
        "layers_offloaded": None,
    }

    try:
        res = subprocess.run(
            [
                "nvidia-smi",
                "--query-gpu=memory.total,memory.used,memory.free,utilization.gpu,name",
                "--format=csv,nounits,noheader",
            ],
            capture_output=True, text=True, timeout=2,
        )
        if res.returncode == 0 and res.stdout.strip():
            parts = [p.strip() for p in res.stdout.strip().splitlines()[0].split(",")]
            if len(parts) >= 5:
                tot = int(parts[0])
                used = int(parts[1])
                free = int(parts[2])
                util = int(parts[3])
                gpu_data.update({
                    "available": True,
                    "total_mb": tot,
                    "used_mb": used,
                    "free_mb": free,
                    "percent": round((used / tot) * 100, 1) if tot > 0 else 0.0,
                    "utilization_percent": util,
                    "name": parts[4],
                    "backend": "NVIDIA GPU",
                })
    except Exception:
        pass

    llm_provider = Setting.get("llm_provider", "local")
    local_model_key = Setting.get("local_model", "foundation-sec")
    api_model = Setting.get("api_model", "deepseek-chat")
    configured_model = (
        MODEL_CATALOG.get(local_model_key, {}).get("label", local_model_key)
        if llm_provider == "local"
        else api_model
    )

    provider_ok = False
    try:
        provider = get_provider({
            "llm_provider": llm_provider,
            "llama_url": safe_llm_url(
                Setting.get("llama_url", "http://127.0.0.1:8080"),
                "http://127.0.0.1:8080", local=True,
            ),
            "local_model": local_model_key,
            "api_base_url": safe_llm_url(
                Setting.get("api_base_url", "https://api.deepseek.com/v1"),
                "https://api.deepseek.com/v1", local=False,
            ),
            "api_model": api_model,
            "api_key": Setting.get("api_key", ""),
        })
        health = await provider.health()
        provider_ok = bool(health.get("ok", False))
    except Exception:
        provider_ok = False

    return {
        "status": "healthy",
        "gpu": gpu_data,
        "ram": ram_data,
        "cpu": {
            "percent": psutil.cpu_percent(),
            "cores": psutil.cpu_count(logical=True),
        },
        "inference": {
            "engine": "llama-server" if llm_provider == "local" else "cloud-api",
            "model": configured_model,
            "reachable": provider_ok,
            "prompt_speed_tps": None,
            "gen_speed_tps": None,
            "context_window": 4096 if llm_provider == "local" else None,
            "status": "online" if provider_ok else "offline",
        },
    }
