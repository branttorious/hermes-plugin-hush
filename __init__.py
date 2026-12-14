"""Hermes Agent plugin entrypoint for Hush (`hermes-plugin-hush`).

Registers:
- Firewall hooks (`pre_llm_call`, `pre_tool_call`, `transform_terminal_output`,
  `transform_tool_result`, `on_session_finalize`, `on_session_reset`, `on_session_delete`)
- Firewall middleware (`llm_request`, `tool_request`)
- Batch & diagnostic tools (`hush_audit`, `hush_scan_text`, `hush_session`)
"""

from __future__ import annotations

import json
from typing import Any

from .hush.batch import audit_path
from .hush.detector import RuleDetector
from .hush.firewall import FirewallConfig, HushFirewall
from .hush.profiles import ProfileId

_HUSH_AUDIT_SCHEMA: dict[str, Any] = {
    "name": "hush_audit",
    "description": (
        "Locally scan a file or directory tree for sensitive PII and secrets "
        "(private keys, DB URLs, Bearer/GitHub tokens, emails, phones, SSNs, "
        "payment cards, and custom terms). Returns a secret-free JSON report "
        "with file paths, line/column numbers, categories, and masked snippets."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "path": {
                "type": "string",
                "description": "Path to a file or directory to audit.",
            },
            "profile": {
                "type": "string",
                "enum": [p.value for p in ProfileId],
                "description": "Optional detection profile override (default: configured profile).",
            },
            "include_globs": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Optional glob patterns to include (e.g. ['*.env*', '*.py']).",
            },
            "exclude_globs": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Optional glob patterns to exclude.",
            },
            "respect_gitignore": {
                "type": "boolean",
                "description": "Skip .gitignore matches and standard build/VCS dirs (default: true).",
            },
            "max_file_bytes": {
                "type": "integer",
                "description": "Skip files larger than this byte limit (default: 1048576).",
            },
            "max_files": {
                "type": "integer",
                "description": "Maximum number of files to inspect (default: 1000).",
            },
            "max_findings": {
                "type": "integer",
                "description": "Maximum detailed findings returned in report (default: 500).",
            },
            "include_masked_context": {
                "type": "boolean",
                "description": "Include single-line masked context snippets (default: true).",
            },
        },
        "required": ["path"],
    },
}

_HUSH_SCAN_TEXT_SCHEMA: dict[str, Any] = {
    "name": "hush_scan_text",
    "description": (
        "Scan a text string locally for sensitive PII and secrets and return "
        "category counts, rule reasons, and optionally the masked text using "
        "the active session aliases."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "text": {
                "type": "string",
                "description": "Text to inspect for sensitive information.",
            },
            "profile": {
                "type": "string",
                "enum": [p.value for p in ProfileId],
                "description": "Optional detection profile override.",
            },
            "return_masked": {
                "type": "boolean",
                "description": "Include masked text using session aliases (default: true).",
            },
        },
        "required": ["text"],
    },
}

_HUSH_SESSION_SCHEMA: dict[str, Any] = {
    "name": "hush_session",
    "description": (
        "Inspect or manage the current Hush privacy session: check status "
        "(active policies, profile, mapping count, TTL), clear in-memory "
        "alias mappings, or switch the session detection profile."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "action": {
                "type": "string",
                "enum": ["status", "clear", "set_profile"],
                "description": "Session operation to perform.",
            },
            "profile": {
                "type": "string",
                "enum": [p.value for p in ProfileId],
                "description": "Required when action is 'set_profile'.",
            },
        },
        "required": ["action"],
    },
}


def _session_id_from_kwargs(kwargs: dict[str, Any]) -> str:
    sid = kwargs.get("session_id") or kwargs.get("task_id") or ""
    return str(sid).strip() or "__default__"


def register(ctx: Any) -> HushFirewall:
    """Register Hush firewall hooks, middleware, and tools with Hermes."""

    def _load_config() -> FirewallConfig:
        getter = getattr(ctx, "get_config", None)
        if callable(getter):
            return FirewallConfig.from_getter(
                lambda key, default=None: getter(key, default=default)
            )
        return FirewallConfig()

    detector = RuleDetector()
    firewall = HushFirewall(detector=detector, config_loader=_load_config)

    # --- Tool Handlers ---

    def handle_hush_audit(args: dict[str, Any], **kwargs: Any) -> str:
        cfg = firewall.get_config()
        session_id = _session_id_from_kwargs(kwargs)
        profile = str(
            args.get("profile") or firewall.effective_profile(session_id, cfg)
        )
        try:
            report = audit_path(
                args["path"],
                detector=detector,
                profile=profile,
                ssn_policy=cfg.ssn_policy,
                custom_terms=cfg.custom_terms,
                include_globs=args.get("include_globs") or (),
                exclude_globs=args.get("exclude_globs") or (),
                respect_gitignore=bool(args.get("respect_gitignore", True)),
                max_file_bytes=int(args.get("max_file_bytes", 1_048_576)),
                max_files=int(args.get("max_files", 1000)),
                max_findings=int(args.get("max_findings", 500)),
                include_masked_context=bool(args.get("include_masked_context", True)),
            )
            return json.dumps(report, indent=2)
        except Exception as exc:
            return json.dumps({"error": str(exc)})

    def handle_hush_scan_text(args: dict[str, Any], **kwargs: Any) -> str:
        cfg = firewall.get_config()
        session_id = _session_id_from_kwargs(kwargs)
        text = str(args.get("text") or "")
        profile = args.get("profile")
        return_masked = bool(args.get("return_masked", True))
        try:
            if return_masked:
                masked, findings = firewall.mask_with_session(
                    text,
                    session_id=session_id,
                    profile_override=profile,
                    cfg=cfg,
                )
            else:
                findings = firewall.detect_active(
                    text,
                    session_id=session_id,
                    profile_override=profile,
                    cfg=cfg,
                )
                masked = None

            counts: dict[str, int] = {}
            for f in findings:
                counts[f.kind] = counts.get(f.kind, 0) + 1

            payload: dict[str, Any] = {
                "profile": profile or firewall.effective_profile(session_id, cfg),
                "total_findings": len(findings),
                "totals_by_kind": dict(sorted(counts.items())),
                "findings": [
                    {
                        "kind": f.kind,
                        "reason": f.reason,
                        "start": f.start,
                        "end": f.end,
                        **({"label": f.custom_label} if f.custom_label else {}),
                    }
                    for f in findings
                ],
            }
            if masked is not None:
                payload["masked_text"] = masked
            return json.dumps(payload, indent=2)
        except Exception as exc:
            return json.dumps({"error": str(exc)})

    def handle_hush_session(args: dict[str, Any], **kwargs: Any) -> str:
        cfg = firewall.get_config()
        session_id = _session_id_from_kwargs(kwargs)
        action = str(args.get("action") or "status").strip().lower()

        if action == "clear":
            cleared = firewall.sessions.clear(session_id)
            return json.dumps(
                {
                    "action": "clear",
                    "cleared": cleared,
                    "profile": firewall.effective_profile(session_id, cfg),
                },
                indent=2,
            )

        if action == "set_profile":
            raw_profile = str(args.get("profile") or "").strip().lower()
            try:
                active = firewall.set_session_profile(session_id, raw_profile)
            except ValueError:
                return json.dumps(
                    {
                        "error": f"Unknown profile {raw_profile!r}",
                        "valid_profiles": [p.value for p in ProfileId],
                    },
                    indent=2,
                )
            return json.dumps(
                {"action": "set_profile", "profile": active},
                indent=2,
            )

        status = firewall.sessions.get(session_id).status()
        return json.dumps(
            {
                "action": "status",
                "profile": firewall.effective_profile(session_id, cfg),
                "prompt_policy": cfg.prompt_policy,
                "tool_output_policy": cfg.tool_output_policy,
                "rehydrate_enabled": cfg.rehydrate_enabled,
                "rehydrate_allowlist": list(cfg.rehydrate_allowlist),
                "alias_session": {
                    "active": status.active,
                    "generation": status.generation,
                    "mapping_count": status.mapping_count,
                    "bytes_used": status.bytes_used,
                    "expires_in_ms": status.expires_in_ms,
                    "activity": status.activity,
                },
            },
            indent=2,
        )

    # --- Register Tools ---
    ctx.register_tool(
        name="hush_audit",
        toolset="hush",
        schema=_HUSH_AUDIT_SCHEMA,
        handler=handle_hush_audit,
        description="Batch-audit a file or directory for PII and secrets.",
    )
    ctx.register_tool(
        name="hush_scan_text",
        toolset="hush",
        schema=_HUSH_SCAN_TEXT_SCHEMA,
        handler=handle_hush_scan_text,
        description="Scan text locally for PII/secrets and optionally mask with session aliases.",
    )
    ctx.register_tool(
        name="hush_session",
        toolset="hush",
        schema=_HUSH_SESSION_SCHEMA,
        handler=handle_hush_session,
        description="Inspect or manage Hush session privacy settings and alias mappings.",
    )

    # --- Register Lifecycle & Firewall Hooks ---
    ctx.register_hook("pre_llm_call", firewall.on_pre_llm_call)
    ctx.register_hook("pre_tool_call", firewall.on_pre_tool_call)
    ctx.register_hook("transform_terminal_output", firewall.on_transform_terminal_output)
    ctx.register_hook("transform_tool_result", firewall.on_transform_tool_result)
    ctx.register_hook("on_session_finalize", firewall.on_session_cleanup)
    ctx.register_hook("on_session_reset", firewall.on_session_cleanup)
    ctx.register_hook("on_session_delete", firewall.on_session_cleanup)

    # --- Register Request Middleware ---
    ctx.register_middleware("llm_request", firewall.on_llm_request)
    ctx.register_middleware("tool_request", firewall.on_tool_request)

    return firewall
