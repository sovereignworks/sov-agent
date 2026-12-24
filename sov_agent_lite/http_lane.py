"""Stateless OpenAI-compatible HTTP lane execution (local & fail-closed OpenRouter)."""

from __future__ import annotations

from .adapters import run_openai_http_adapter
from .privacy import redact_log_text
from .trace import TraceRecorder


def _build_openrouter_request(lane_env: dict[str, str], dispatch_spec: dict | None) -> tuple[str, dict]:
    api_key = str(lane_env.get("OPENROUTER_API_KEY") or "").strip()
    if not api_key:
        raise ValueError("missing_openrouter_api_key")
    if not dispatch_spec or not isinstance(dispatch_spec, dict):
        raise ValueError("missing_openrouter_provider_routing")
    provider_cfg = dispatch_spec.get("provider")
    max_tokens = dispatch_spec.get("max_tokens")
    if (
        not isinstance(provider_cfg, dict)
        or not provider_cfg.get("only")
        or not isinstance(provider_cfg.get("max_price"), dict)
        or isinstance(max_tokens, bool)
        or not isinstance(max_tokens, int)
        or max_tokens < 1
    ):
        raise ValueError("missing_openrouter_provider_routing")
    extra_body = {
        "max_tokens": max_tokens,
        "usage": {"include": True},
        "provider": dict(provider_cfg),
    }
    return api_key, extra_body


def _resolve_http_lane_auth(
    client: str, lane, lane_env: dict[str, str], dispatch_spec: dict | None,
) -> tuple[str, str, dict | None]:
    endpoint = str(getattr(lane, "endpoint", "") or "").strip()
    if not endpoint:
        raise ValueError(f"missing_{client}_endpoint")
    if client == "openrouter":
        api_key, extra_body = _build_openrouter_request(lane_env, dispatch_spec)
        return endpoint, api_key, extra_body
    return endpoint, lane_env.get("LOCAL_API_KEY") or lane_env.get("OPENAI_API_KEY") or "", None


def _http_extra_meta(res: dict) -> dict:
    extra: dict = {}
    if isinstance(res.get("model"), str) and res["model"].strip():
        extra["model"] = res["model"]
    if isinstance(res.get("provider"), str) and res["provider"].strip():
        extra["provider"] = res["provider"]
    if not isinstance(res.get("cost_usd"), bool) and isinstance(res.get("cost_usd"), (int, float)):
        extra["cost_usd"] = float(res["cost_usd"])
    if res.get("timed_out"):
        extra["timed_out"] = True
    return extra


def _verify_openrouter_receipt(res: dict, dispatch_spec: dict) -> tuple[bool, str, str]:
    raw_cost = res.get("cost_usd")
    max_call_usd = float(dispatch_spec.get("max_call_usd") or 0.0)
    if not isinstance(raw_cost, bool) and isinstance(raw_cost, (int, float)) and max_call_usd > 0 and float(raw_cost) > max_call_usd + 1e-9:
        return False, "failed", f"openrouter_cost_overrun:{float(raw_cost):.4f}>{max_call_usd:.4f}"
    allowed = {str(p).strip().lower() for p in ((dispatch_spec.get("provider") or {}).get("only") or ())}
    actual_provider = str(res.get("provider") or "").strip()
    if not actual_provider:
        return False, "failed", "openrouter_provider_missing"
    if actual_provider.lower() not in allowed:
        return False, "failed", f"openrouter_provider_mismatch:{actual_provider}"
    expected_model = str(dispatch_spec.get("requested_model") or "").strip()
    actual_model = str(res.get("model") or "").strip()
    if not actual_model:
        return False, "failed", "openrouter_model_missing"
    if expected_model and actual_model.lower() != expected_model.lower():
        return False, "failed", f"openrouter_model_mismatch:{actual_model}!={expected_model}"
    return True, "done", ""


def execute_http_lane(
    client: str, lane, model: str, prompt: str, *, timeout_s: float, attachments, lane_env: dict[str, str],
    writable_workspace: bool, effective_mode: str, resume_session_id: str | None, agile_mcp: dict | None,
    trace_path: str | None, trace_meta: dict | None, paid_provider_routing: dict | None = None,
    adapter_fn=None,
) -> dict:
    if writable_workspace or effective_mode != "none" or resume_session_id or agile_mcp:
        raise ValueError(f"{client}_lane_stateless_only")
    endpoint, api_key, extra_body = _resolve_http_lane_auth(client, lane, lane_env, paid_provider_routing)
    meta = {**dict(trace_meta or {}), "prompt": prompt, "writable_workspace": False}
    recorder = TraceRecorder(trace_path, call_id=str(meta.get("call_id") or ""), client=client, meta=meta, extra_secrets=(api_key,) if api_key else ())
    call_adapter = adapter_fn or run_openai_http_adapter
    res = call_adapter(endpoint, model, prompt, timeout_s=timeout_s, attachments=attachments, api_key=api_key, extra_body=extra_body)
    ok, state, raw_err = bool(res.get("ok")), str(res.get("state") or "failed"), str(res.get("error") or "")
    if client == "openrouter" and ok and isinstance(paid_provider_routing, dict):
        ok, state, raw_err = _verify_openrouter_receipt(res, paid_provider_routing)
    err = redact_log_text(raw_err.replace(api_key, "[REDACTED]") if api_key else raw_err)
    telemetry = recorder.finish(state=state, ok=ok, error=err)
    return {
        **telemetry, **_http_extra_meta(res), "ok": ok, "state": state,
        "answer": str(res.get("answer") or "") if ok else "", "error": err, "session_id": None,
        "input_tokens": int(res.get("input_tokens") or 0), "output_tokens": int(res.get("output_tokens") or 0),
    }
