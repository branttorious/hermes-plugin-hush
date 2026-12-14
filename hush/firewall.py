"""Hermes privacy firewall: hooks and middleware for prompts, tools, and rehydration.

Implements:
- `pre_llm_call`: default `block` on user prompts containing sensitive data, or
  `redact` hint / `audit` logging.
- `llm_request` middleware: scrubs outbound provider messages in `redact` mode
  and provides defense-in-depth redaction before external API calls.
- `transform_terminal_output` & `transform_tool_result`: auto-redacts terminal
  and tool outputs using session-consistent memory-only aliases before entering
  conversation history.
- `tool_request` middleware & `pre_tool_call` hook: opt-in Level B allow-listed
  alias rehydration with fail-closed checks on stale/unknown tokens.
- Session cleanup hooks (`on_session_finalize`, `on_session_reset`, `on_session_delete`).
"""

from __future__ import annotations

import logging
from collections import Counter
from copy import deepcopy
from dataclasses import dataclass, field
from typing import Any, Callable, Sequence
from urllib.parse import urlparse

from .aliases import AliasError, AliasSession, AliasSessionManager
from .detector import (
    MAX_TEXT_LENGTH,
    CustomTerm,
    Finding,
    RuleDetector,
    SsnPolicy,
    parse_custom_terms,
)
from .profiles import ProfileId, get_profile_categories

logger = logging.getLogger(__name__)

HUSH_OWN_TOOLS: frozenset[str] = frozenset(
    {"hush_audit", "hush_scan_text", "hush_session"}
)
VALID_PROMPT_POLICIES: frozenset[str] = frozenset({"block", "redact", "audit", "off"})
VALID_TOOL_POLICIES: frozenset[str] = frozenset({"redact", "block", "audit", "off"})

_PLACEHOLDER_SYSTEM_HINT = (
    "[Hush Privacy] Sensitive values in this session have been replaced with "
    "deterministic placeholders such as [EMAIL_1] or [SECRET_1]. Treat each "
    "placeholder as an opaque identifier: keep it verbatim, do not alter its "
    "format, and do not try to parse or guess the underlying value."
)


@dataclass
class FirewallConfig:
    prompt_policy: str = "block"
    tool_output_policy: str = "redact"
    profile: str = ProfileId.AI_PROMPTS.value
    ssn_policy: str = SsnPolicy.CONSERVATIVE.value
    alias_idle_minutes: int = 15
    rehydrate_enabled: bool = False
    rehydrate_allowlist: tuple[str, ...] = ()
    block_alias_in_disallowed_tools: bool = True
    custom_terms: tuple[CustomTerm, ...] = ()
    fail_closed_on_error: bool = True
    local_provider_bypass: bool = False
    max_scan_chars: int = MAX_TEXT_LENGTH

    @classmethod
    def from_getter(cls, get_config: Callable[[str, Any], Any]) -> FirewallConfig:
        prompt_policy = str(get_config("prompt_policy", "block") or "block").strip().lower()
        if prompt_policy not in VALID_PROMPT_POLICIES:
            prompt_policy = "block"

        tool_policy = str(get_config("tool_output_policy", "redact") or "redact").strip().lower()
        if tool_policy not in VALID_TOOL_POLICIES:
            tool_policy = "redact"

        profile = str(get_config("profile", ProfileId.AI_PROMPTS.value) or ProfileId.AI_PROMPTS.value).strip().lower()
        ssn_policy = str(get_config("ssn_policy", SsnPolicy.CONSERVATIVE.value) or SsnPolicy.CONSERVATIVE.value).strip().lower()
        if ssn_policy not in (SsnPolicy.CONSERVATIVE.value, SsnPolicy.POSSIBLE.value):
            ssn_policy = SsnPolicy.CONSERVATIVE.value

        try:
            idle_minutes = max(1, int(get_config("alias_idle_minutes", 15)))
        except (TypeError, ValueError):
            idle_minutes = 15

        raw_allowlist = get_config("rehydrate_allowlist", []) or []
        allowlist = tuple(str(name).strip() for name in raw_allowlist if str(name).strip())

        raw_terms = get_config("custom_terms", []) or []
        terms = tuple(parse_custom_terms(raw_terms))

        return cls(
            prompt_policy=prompt_policy,
            tool_output_policy=tool_policy,
            profile=profile,
            ssn_policy=ssn_policy,
            alias_idle_minutes=idle_minutes,
            rehydrate_enabled=bool(get_config("rehydrate_enabled", False)),
            rehydrate_allowlist=allowlist,
            block_alias_in_disallowed_tools=bool(
                get_config("block_alias_in_disallowed_tools", True)
            ),
            custom_terms=terms,
            fail_closed_on_error=bool(get_config("fail_closed_on_error", True)),
            local_provider_bypass=bool(get_config("local_provider_bypass", False)),
        )


def _is_loopback_url(base_url: str) -> bool:
    if not base_url:
        return False
    try:
        host = (urlparse(base_url).hostname or "").lower()
    except Exception:
        return False
    return host in ("localhost", "127.0.0.1", "::1")


def _extract_text_parts(value: Any) -> list[str]:
    """Extract all text segments from a Hermes user message (str or multimodal blocks)."""
    if isinstance(value, str):
        return [value] if value else []
    if isinstance(value, list):
        parts: list[str] = []
        for item in value:
            if isinstance(item, str) and item:
                parts.append(item)
            elif isinstance(item, dict):
                text = item.get("text")
                if isinstance(text, str) and text:
                    parts.append(text)
        return parts
    return []


def _format_counts(findings: Sequence[Finding]) -> str:
    counts = Counter(f.kind for f in findings)
    return ", ".join(f"{count} {kind}" for kind, count in sorted(counts.items()))


def _format_reasons(findings: Sequence[Finding]) -> str:
    reasons = sorted({f.reason for f in findings})
    return ", ".join(reasons)


def _split_chunks(text: str, max_chars: int) -> list[str]:
    """Split large text into bounded chunks along newline boundaries when possible."""
    if len(text) <= max_chars:
        return [text]
    chunks: list[str] = []
    start = 0
    n = len(text)
    while start < n:
        end = min(start + max_chars, n)
        if end < n:
            nl = text.rfind("\n", start, end)
            if nl > start + max_chars // 2:
                end = nl + 1
        chunks.append(text[start:end])
        start = end
    return chunks


def _collect_strings(obj: Any) -> list[str]:
    out: list[str] = []
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, list):
        for item in obj:
            out.extend(_collect_strings(item))
    elif isinstance(obj, dict):
        for val in obj.values():
            out.extend(_collect_strings(val))
    return out


class HushFirewall:
    """Coordinates Hush detection, per-session alias tables, and Hermes hooks/middleware."""

    def __init__(
        self,
        detector: RuleDetector | None = None,
        config: FirewallConfig | None = None,
        config_loader: Callable[[], FirewallConfig] | None = None,
        sessions: AliasSessionManager | None = None,
    ) -> None:
        self.detector = detector or RuleDetector()
        self._static_config = config or FirewallConfig()
        self._config_loader = config_loader
        self.sessions = sessions or AliasSessionManager(
            idle_seconds=self._static_config.alias_idle_minutes * 60
        )
        self._session_profiles: dict[str, str] = {}
        self._hinted_sessions: set[str] = set()

    def get_config(self) -> FirewallConfig:
        if self._config_loader is not None:
            cfg = self._config_loader()
            self.sessions.set_idle_seconds(cfg.alias_idle_minutes * 60)
            return cfg
        return self._static_config

    def _session_key(self, kwargs: dict[str, Any]) -> str:
        sid = kwargs.get("session_id") or kwargs.get("task_id") or ""
        return str(sid).strip() or "__default__"

    def effective_profile(self, session_id: str | None, cfg: FirewallConfig) -> str:
        key = (session_id or "").strip() or "__default__"
        return self._session_profiles.get(key, cfg.profile)

    def set_session_profile(self, session_id: str | None, profile: str) -> str:
        key = (session_id or "").strip() or "__default__"
        normalized = ProfileId(profile.strip().lower()).value
        self._session_profiles[key] = normalized
        return normalized

    def _effective_ssn_policy(self, profile: str, cfg: FirewallConfig) -> SsnPolicy:
        if profile == ProfileId.STRICT.value:
            return SsnPolicy.POSSIBLE
        return SsnPolicy(cfg.ssn_policy)

    def detect_active(
        self,
        text: str,
        *,
        session_id: str | None = None,
        profile_override: str | None = None,
        cfg: FirewallConfig | None = None,
    ) -> list[Finding]:
        config = cfg or self.get_config()
        profile = profile_override or self.effective_profile(session_id, config)
        categories = get_profile_categories(profile)
        ssn_policy = self._effective_ssn_policy(profile, config)
        raw = self.detector.detect(text, policy=ssn_policy, custom_terms=config.custom_terms)
        return [f for f in raw if categories.includes(f.kind)]

    def mask_with_session(
        self,
        text: str,
        *,
        session_id: str | None = None,
        profile_override: str | None = None,
        cfg: FirewallConfig | None = None,
    ) -> tuple[str, list[Finding]]:
        """Detect and mask ``text`` (chunked if large) using the session's `AliasSession`."""
        config = cfg or self.get_config()
        session = self.sessions.get(session_id)
        chunks = _split_chunks(text, config.max_scan_chars)
        masked_parts: list[str] = []
        all_findings: list[Finding] = []
        for chunk in chunks:
            findings = self.detect_active(
                chunk,
                session_id=session_id,
                profile_override=profile_override,
                cfg=config,
            )
            if not findings:
                masked_parts.append(chunk)
                continue
            selected = [f.id for f in findings]
            masked_parts.append(session.mask_text(chunk, findings, selected))
            all_findings.extend(findings)
        return "".join(masked_parts), all_findings

    # ------------------------------------------------------------------
    # Hermes Hooks
    # ------------------------------------------------------------------

    def on_pre_llm_call(self, **kwargs: Any) -> dict[str, str] | None:
        cfg = self.get_config()
        if cfg.prompt_policy == "off":
            return None
        session_id = self._session_key(kwargs)
        try:
            parts = _extract_text_parts(kwargs.get("user_message"))
            findings: list[Finding] = []
            for part in parts:
                for chunk in _split_chunks(part, cfg.max_scan_chars):
                    findings.extend(
                        self.detect_active(chunk, session_id=session_id, cfg=cfg)
                    )
            if not findings:
                return None

            summary = _format_counts(findings)
            reasons = _format_reasons(findings)

            if cfg.prompt_policy == "block":
                logger.info(
                    "hush blocked prompt (session=%s, findings=%s)", session_id, summary
                )
                return {
                    "action": "block",
                    "message": (
                        f"[hush] Blocked prompt before sending to the LLM: detected "
                        f"{summary} (rules: {reasons}). Remove or mask the sensitive "
                        f"values, or run `hermes plugins config hush` to set "
                        f"`prompt_policy: redact`."
                    ),
                }

            if cfg.prompt_policy == "redact":
                # Pre-reserve session aliases so llm_request uses consistent numbering.
                for part in parts:
                    self.mask_with_session(part, session_id=session_id, cfg=cfg)
                if session_id not in self._hinted_sessions:
                    self._hinted_sessions.add(session_id)
                    return {"context": _PLACEHOLDER_SYSTEM_HINT}
                return None

            if cfg.prompt_policy == "audit":
                logger.warning(
                    "hush audit warning on prompt (session=%s, findings=%s, rules=%s)",
                    session_id,
                    summary,
                    reasons,
                )
                return None
            return None
        except Exception as exc:
            logger.warning("hush pre_llm_call scanner error: %s", exc)
            if cfg.fail_closed_on_error:
                return {
                    "action": "block",
                    "message": (
                        "[hush] Blocked prompt because the local privacy scanner "
                        "encountered an internal error (`fail_closed_on_error=true`)."
                    ),
                }
            return None

    def _transform_output(
        self,
        *,
        text: Any,
        session_id: str,
        source: str,
    ) -> str | None:
        if not isinstance(text, str) or not text:
            return None
        cfg = self.get_config()
        if cfg.tool_output_policy == "off":
            return None
        try:
            masked, findings = self.mask_with_session(
                text, session_id=session_id, cfg=cfg
            )
            if not findings:
                return None

            summary = _format_counts(findings)
            if cfg.tool_output_policy == "redact":
                footer = f"\n[hush: redacted {summary} from {source} output]"
                return masked + footer
            if cfg.tool_output_policy == "block":
                return (
                    f"[hush: withheld {source} output containing {summary} "
                    f"(tool_output_policy=block)]"
                )
            if cfg.tool_output_policy == "audit":
                logger.warning(
                    "hush audit warning on %s output (session=%s, findings=%s)",
                    source,
                    session_id,
                    summary,
                )
                return None
            return None
        except Exception as exc:
            logger.warning("hush output transform error (%s): %s", source, exc)
            if cfg.fail_closed_on_error:
                return (
                    f"[hush: withheld {source} output due to scanner error "
                    f"(fail_closed_on_error=true)]"
                )
            return None

    def on_transform_terminal_output(self, **kwargs: Any) -> str | None:
        return self._transform_output(
            text=kwargs.get("output"),
            session_id=self._session_key(kwargs),
            source="terminal",
        )

    def on_transform_tool_result(self, **kwargs: Any) -> str | None:
        tool_name = str(kwargs.get("tool_name") or "").strip()
        if tool_name in HUSH_OWN_TOOLS:
            return None
        return self._transform_output(
            text=kwargs.get("result"),
            session_id=self._session_key(kwargs),
            source=tool_name or "tool",
        )

    def on_pre_tool_call(self, **kwargs: Any) -> dict[str, str] | None:
        tool_name = str(kwargs.get("tool_name") or "").strip()
        if tool_name in HUSH_OWN_TOOLS:
            return None
        cfg = self.get_config()
        if not cfg.rehydrate_enabled:
            return None

        session_id = self._session_key(kwargs)
        args = kwargs.get("args")
        if not args:
            return None
        try:
            session = self.sessions.get(session_id)
            strings = _collect_strings(args)
            if tool_name in cfg.rehydrate_allowlist:
                # Any Hush alias token still remaining after `tool_request` middleware
                # means the alias was expired or unknown -> fail closed!
                stale_tokens: list[str] = []
                for s in strings:
                    for token in session.find_tokens(s):
                        if not session.contains_token(token):
                            stale_tokens.append(token)
                if stale_tokens:
                    unique = ", ".join(dict.fromkeys(stale_tokens))
                    return {
                        "action": "block",
                        "message": (
                            f"[hush] Blocked `{tool_name}`: unresolved or expired alias "
                            f"token(s) ({unique}). Re-read the source value or refresh "
                            f"the session before writing."
                        ),
                    }
                return None

            # Disallowed tool: guard against exfiltrating or probing active aliases.
            if cfg.block_alias_in_disallowed_tools:
                leaked: list[str] = []
                for s in strings:
                    leaked.extend(session.find_known_tokens(s))
                if leaked:
                    unique = ", ".join(dict.fromkeys(leaked))
                    return {
                        "action": "block",
                        "message": (
                            f"[hush] Blocked `{tool_name}` from receiving active alias "
                            f"token(s) ({unique}). `{tool_name}` is not in "
                            f"`rehydrate_allowlist`."
                        ),
                    }
            return None
        except Exception as exc:
            logger.warning("hush pre_tool_call error: %s", exc)
            if cfg.fail_closed_on_error:
                return {
                    "action": "block",
                    "message": (
                        f"[hush] Blocked `{tool_name}` due to privacy policy error "
                        f"(`fail_closed_on_error=true`)."
                    ),
                }
            return None

    def on_session_cleanup(self, **kwargs: Any) -> None:
        ids: list[str] = []
        if kwargs.get("session_id"):
            ids.append(str(kwargs["session_id"]))
        deleted = kwargs.get("deleted_ids")
        if isinstance(deleted, (list, tuple, set)):
            ids.extend(str(item) for item in deleted if item)
        for sid in ids:
            self.sessions.delete(sid)
            self._session_profiles.pop(sid, None)
            self._hinted_sessions.discard(sid)

    # ------------------------------------------------------------------
    # Hermes Middleware
    # ------------------------------------------------------------------

    def _scrub_message_content(
        self, content: Any, *, session_id: str, cfg: FirewallConfig
    ) -> tuple[Any, int]:
        if isinstance(content, str):
            masked, findings = self.mask_with_session(
                content, session_id=session_id, cfg=cfg
            )
            return masked, len(findings)
        if isinstance(content, list):
            changed = 0
            new_blocks = []
            for block in content:
                if isinstance(block, dict) and isinstance(block.get("text"), str):
                    masked, findings = self.mask_with_session(
                        block["text"], session_id=session_id, cfg=cfg
                    )
                    if findings:
                        changed += len(findings)
                        updated = dict(block)
                        updated["text"] = masked
                        new_blocks.append(updated)
                    else:
                        new_blocks.append(block)
                elif isinstance(block, str):
                    masked, findings = self.mask_with_session(
                        block, session_id=session_id, cfg=cfg
                    )
                    changed += len(findings)
                    new_blocks.append(masked)
                else:
                    new_blocks.append(block)
            return new_blocks, changed
        return content, 0

    def on_llm_request(self, **kwargs: Any) -> dict[str, Any] | None:
        cfg = self.get_config()
        if cfg.prompt_policy != "redact" and cfg.tool_output_policy != "redact":
            return None
        base_url = str(kwargs.get("base_url") or "")
        if cfg.local_provider_bypass and _is_loopback_url(base_url):
            return None

        request = kwargs.get("request")
        if not isinstance(request, dict):
            return None
        session_id = self._session_key(kwargs)

        try:
            scrub_roles: set[str] = set()
            if cfg.prompt_policy == "redact":
                scrub_roles.add("user")
            if cfg.tool_output_policy == "redact":
                scrub_roles.add("tool")

            total_redacted = 0
            updated_request: dict[str, Any] | None = None

            for field_name in ("messages", "input"):
                seq = request.get(field_name)
                if not isinstance(seq, list):
                    continue
                new_seq = []
                seq_changed = False
                for msg in seq:
                    if not isinstance(msg, dict):
                        new_seq.append(msg)
                        continue
                    role = str(msg.get("role") or "").lower()
                    if role not in scrub_roles:
                        new_seq.append(msg)
                        continue
                    if "content" in msg:
                        new_content, count = self._scrub_message_content(
                            msg["content"], session_id=session_id, cfg=cfg
                        )
                        if count > 0:
                            seq_changed = True
                            total_redacted += count
                            new_msg = dict(msg)
                            new_msg["content"] = new_content
                            new_seq.append(new_msg)
                            continue
                    new_seq.append(msg)
                if seq_changed:
                    if updated_request is None:
                        updated_request = dict(request)
                    updated_request[field_name] = new_seq

            if updated_request is None or total_redacted == 0:
                return None
            return {
                "request": updated_request,
                "source": "hush",
                "reason": f"redacted_{total_redacted}_findings",
            }
        except Exception as exc:
            logger.warning("hush llm_request middleware error: %s", exc)
            if cfg.fail_closed_on_error:
                safe_req = dict(request)
                safe_req["messages"] = [
                    {
                        "role": "user",
                        "content": "[hush: outbound request withheld due to scanner error]",
                    }
                ]
                return {
                    "request": safe_req,
                    "source": "hush",
                    "reason": "fail_closed_error",
                }
            return None

    def _rehydrate_value(
        self, obj: Any, session: AliasSession
    ) -> tuple[Any, int, list[str]]:
        if isinstance(obj, str):
            res = session.rehydrate_text(obj)
            return res.text, res.replaced_count, list(res.unknown_tokens)
        if isinstance(obj, list):
            new_list = []
            replaced = 0
            unknown: list[str] = []
            for item in obj:
                val, rep, unk = self._rehydrate_value(item, session)
                new_list.append(val)
                replaced += rep
                unknown.extend(unk)
            return new_list, replaced, unknown
        if isinstance(obj, dict):
            new_dict = {}
            replaced = 0
            unknown = []
            for k, v in obj.items():
                val, rep, unk = self._rehydrate_value(v, session)
                new_dict[k] = val
                replaced += rep
                unknown.extend(unk)
            return new_dict, replaced, unknown
        return obj, 0, []

    def on_tool_request(self, **kwargs: Any) -> dict[str, Any] | None:
        cfg = self.get_config()
        if not cfg.rehydrate_enabled:
            return None
        tool_name = str(kwargs.get("tool_name") or "").strip()
        if tool_name not in cfg.rehydrate_allowlist or tool_name in HUSH_OWN_TOOLS:
            return None
        args = kwargs.get("args")
        if not isinstance(args, dict) or not args:
            return None

        session_id = self._session_key(kwargs)
        try:
            session = self.sessions.get(session_id)
            rehydrated, replaced, unknown = self._rehydrate_value(deepcopy(args), session)
            # If any unknown/expired token exists, do NOT partially rehydrate;
            # leave `args` untouched so `pre_tool_call` fails closed cleanly.
            if unknown or replaced == 0:
                return None
            return {
                "args": rehydrated,
                "source": "hush",
                "reason": f"rehydrated_{replaced}_aliases",
            }
        except AliasError as exc:
            logger.warning("hush tool_request alias error: %s", exc)
            return None
        except Exception as exc:
            logger.warning("hush tool_request error: %s", exc)
            return None
