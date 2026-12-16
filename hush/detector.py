"""Deterministic local privacy detector ported from Hush.

Mirrors `src-tauri/src/hush/detection.rs` (rules.json, ASCII word boundaries,
backtick code-span boundary adjustment for emails, SSN group validation, Luhn
payment-card validation, custom sensitive terms, and UTF-16 span parity).
"""

from __future__ import annotations

import json
import re
import unicodedata
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Callable, Iterable, Sequence

from .category import normalize_label, placeholder

MAX_TEXT_LENGTH = 100_000
_DEFAULT_RULES_PATH = Path(__file__).with_name("rules.json")
_MAX_EMAIL_LOCAL_LEN = 64
_MAX_EMAIL_DOMAIN_LEN = 253
_EMAIL_LOCAL_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.!#$%&'*+/=?^_`{|}~-"
)


class SsnPolicy(str, Enum):
    CONSERVATIVE = "conservative"
    POSSIBLE = "possible"


@dataclass
class Finding:
    id: int
    kind: str
    start: int  # UTF-16 code unit offset (matches Hush fixtures)
    end: int  # UTF-16 code unit offset (matches Hush fixtures)
    reason: str
    char_start: int  # Python str character index
    char_end: int  # Python str character index
    custom_label: str | None = None


@dataclass(frozen=True)
class CustomTerm:
    term: str
    label: str | None = None
    case_sensitive: bool = True


@dataclass(frozen=True)
class _CompiledRule:
    kind: str
    regex: re.Pattern[str]
    capture: int
    boundary_match: Callable[[str], bool]
    reason: str
    policy: SsnPolicy | None


def utf16_len(text: str) -> int:
    """Return the UTF-16 code-unit length of ``text``."""
    return len(text.encode("utf-16-le")) // 2


def _make_boundary_matcher(pattern: str) -> Callable[[str], bool]:
    # Handle Unicode property class from rules.json without external regex deps.
    if pattern == r"[\p{L}\p{N}\p{M}_]":
        def _unicode_word(ch: str) -> bool:
            if ch == "_":
                return True
            cat = unicodedata.category(ch)
            return bool(cat) and cat[0] in ("L", "N", "M")

        return _unicode_word

    compiled = re.compile(pattern)

    def _regex_boundary(ch: str) -> bool:
        return compiled.search(ch) is not None

    return _regex_boundary


def _valid_value(kind: str, text: str) -> bool:
    digits = [ord(c) - 48 for c in text if "0" <= c <= "9"]
    if kind == "SSN":
        if len(digits) != 9:
            return False
        area = digits[0] * 100 + digits[1] * 10 + digits[2]
        return (
            area != 0
            and area != 666
            and area < 900
            and any(d != 0 for d in digits[3:5])
            and any(d != 0 for d in digits[5:9])
        )
    if kind != "CARD":
        return True
    if not (13 <= len(digits) <= 19) or all(d == digits[0] for d in digits):
        return False
    total = 0
    for idx, digit in enumerate(reversed(digits)):
        if idx % 2 == 0:
            total += digit
        else:
            doubled = digit * 2
            total += doubled - 9 if doubled > 9 else doubled
    return total % 10 == 0


def _code_content_starts(text: str) -> list[int]:
    """Index character starts of inline backtick code spans (same policy as Hush)."""
    n = len(text)
    starts = [0] * n
    runs: list[tuple[int, int, bool]] = []
    cursor = 0
    while cursor < n:
        if text[cursor] != "`":
            cursor += 1
            continue
        start = cursor
        while cursor < n and text[cursor] == "`":
            cursor += 1
        before = start
        while before > 0 and text[before - 1] == "\\":
            before -= 1
        runs.append((start, cursor, (start - before) % 2 == 1))

    next_by_len: dict[int, int] = {}
    closers: list[int | None] = [None] * len(runs)
    for i in range(len(runs) - 1, -1, -1):
        run_len = runs[i][1] - runs[i][0]
        closers[i] = next_by_len.get(run_len)
        next_by_len[run_len] = i

    i = 0
    while i < len(runs):
        _, end, escaped = runs[i]
        close = closers[i]
        if not escaped and close is not None:
            close_start = runs[close][0]
            for pos in range(end, close_start):
                starts[pos] = end
            i = close
        i += 1
    return starts


def parse_custom_terms(raw_terms: Iterable[object] | None) -> list[CustomTerm]:
    """Normalize user-configured custom terms from config_schema list items."""
    parsed: list[CustomTerm] = []
    if not raw_terms:
        return parsed
    for item in raw_terms:
        if isinstance(item, CustomTerm):
            if item.term:
                parsed.append(item)
            continue
        if isinstance(item, str):
            val = item.strip()
            if val:
                parsed.append(CustomTerm(term=val))
            continue
        if isinstance(item, dict):
            term = str(item.get("term") or "").strip()
            if not term:
                continue
            raw_label = item.get("label")
            label = normalize_label(str(raw_label)) if raw_label else None
            case_sensitive = bool(item.get("case_sensitive", True))
            parsed.append(CustomTerm(term=term, label=label, case_sensitive=case_sensitive))
    return parsed


class RuleDetector:
    """Compiled local rule detector loaded from Hush's shared `rules.json`."""

    def __init__(self, rules_path: Path | str | None = None) -> None:
        path = Path(rules_path) if rules_path is not None else _DEFAULT_RULES_PATH
        raw_rules = json.loads(path.read_text(encoding="utf-8"))
        compiled: list[_CompiledRule] = []
        for entry in raw_rules:
            policy_val = entry.get("policy")
            policy = SsnPolicy(policy_val) if policy_val else None
            # re.ASCII matches JavaScript/Rust (?-u:\b) ASCII word boundaries.
            regex = re.compile(entry["pattern"], re.ASCII)
            compiled.append(
                _CompiledRule(
                    kind=entry["kind"],
                    regex=regex,
                    capture=int(entry["capture"]),
                    boundary_match=_make_boundary_matcher(entry["boundary"]),
                    reason=entry["reason"],
                    policy=policy,
                )
            )
        self._rules = compiled

    def _iter_email_spans(
        self,
        text: str,
        rule: _CompiledRule,
        code_starts: Sequence[int],
    ) -> Iterable[tuple[int, int]]:
        """Scan for email candidates by anchoring on '@' to avoid O(n^2) backtracking."""
        n = len(text)
        search_pos = 0
        min_start = 0
        while True:
            at = text.find("@", search_pos)
            if at == -1:
                break
            search_pos = at + 1
            floor = max(min_start, code_starts[at])
            local_start = at
            limit = max(floor, at - _MAX_EMAIL_LOCAL_LEN)
            while local_start > limit and text[local_start - 1] in _EMAIL_LOCAL_CHARS:
                local_start -= 1
            if local_start == at:
                continue
            # Reject local parts that run past RFC 5321's 64-character bound.
            if (
                local_start == at - _MAX_EMAIL_LOCAL_LEN
                and local_start > floor
                and text[local_start - 1] in _EMAIL_LOCAL_CHARS
            ):
                continue
            # Allow one extra label (64 chars) past 253 so over-long domains are detected and rejected.
            window_end = min(n, at + 1 + _MAX_EMAIL_DOMAIN_LEN + 64)
            match = rule.regex.match(text, local_start, window_end)
            if match is None:
                continue
            start, end = match.span(rule.capture)
            if start < 0 or end <= start:
                continue
            if (end - (at + 1)) > _MAX_EMAIL_DOMAIN_LEN:
                continue
            yield start, end
            min_start = end
            if end > search_pos:
                search_pos = end

    def detect(
        self,
        text: str,
        policy: SsnPolicy | str = SsnPolicy.CONSERVATIVE,
        custom_terms: Sequence[CustomTerm] = (),
    ) -> list[Finding]:
        """Detect sensitive spans in ``text`` and return non-overlapping findings."""
        if not text:
            return []
        ssn_policy = SsnPolicy(policy) if isinstance(policy, str) else policy
        findings: list[Finding] = []
        occupied = bytearray(len(text))
        code_starts = _code_content_starts(text)

        for rule in self._rules:
            if rule.policy is not None and rule.policy != ssn_policy:
                continue
            spans: Iterable[tuple[int, int]]
            if rule.kind == "EMAIL":
                spans = self._iter_email_spans(text, rule, code_starts)
            else:
                spans = (m.span(rule.capture) for m in rule.regex.finditer(text))
            for start, end in spans:
                if start < 0 or end <= start:
                    continue
                if rule.kind == "EMAIL":
                    content_start = code_starts[end - 1]
                    if content_start > start:
                        at_offset = text.find("@", start, end)
                        if at_offset != -1 and content_start < at_offset:
                            start = content_start
                before = text[start - 1] if start > 0 else None
                after = text[end] if end < len(text) else None
                if (before is not None and rule.boundary_match(before)) or (
                    after is not None and rule.boundary_match(after)
                ):
                    continue
                value = text[start:end]
                if not _valid_value(rule.kind, value) or any(occupied[start:end]):
                    continue
                occupied[start:end] = b"\x01" * (end - start)
                findings.append(
                    Finding(
                        id=0,
                        kind=rule.kind,
                        custom_label=None,
                        start=0,
                        end=0,
                        reason=rule.reason,
                        char_start=start,
                        char_end=end,
                    )
                )

        # Apply user-saved custom terms (longest first to prefer specific matches).
        if custom_terms:
            sorted_terms = sorted(
                (t for t in custom_terms if t.term),
                key=lambda t: len(t.term),
                reverse=True,
            )
            for term in sorted_terms:
                flags = 0 if term.case_sensitive else re.IGNORECASE
                pattern = re.compile(re.escape(term.term), flags)
                for match in pattern.finditer(text):
                    start, end = match.span()
                    if end <= start or any(occupied[start:end]):
                        continue
                    occupied[start:end] = b"\x01" * (end - start)
                    findings.append(
                        Finding(
                            id=0,
                            kind="CUSTOM",
                            custom_label=term.label,
                            start=0,
                            end=0,
                            reason="savedTerm",
                            char_start=start,
                            char_end=end,
                        )
                    )

        findings.sort(key=lambda f: f.char_start)
        char_cursor = 0
        utf16_cursor = 0
        for finding in findings:
            utf16_cursor += utf16_len(text[char_cursor : finding.char_start])
            finding.start = utf16_cursor
            finding.id = utf16_cursor
            utf16_cursor += utf16_len(text[finding.char_start : finding.char_end])
            finding.end = utf16_cursor
            char_cursor = finding.char_end
        return findings


def mask(text: str, findings: Sequence[Finding], selected: Sequence[int]) -> str:
    """Stateless one-shot masking (matches Hush's `detection::mask`)."""
    selected_set = set(selected)
    finding_ids = {f.id for f in findings}
    if not selected_set or any(fid not in finding_ids for fid in selected_set):
        raise ValueError("emptySelection")

    counts: dict[str, int] = {}
    replacements: dict[tuple[str, str], str] = {}
    out: list[str] = []
    cursor = 0
    for finding in findings:
        if finding.id not in selected_set:
            continue
        if (
            finding.char_start < cursor
            or finding.char_end <= finding.char_start
            or finding.char_end > len(text)
        ):
            raise ValueError("stale")
        value = text[finding.char_start : finding.char_end]
        label = placeholder(finding.kind, finding.custom_label)
        key = (label, value)
        replacement = replacements.get(key)
        if replacement is None:
            n = counts.get(label, 0) + 1
            counts[label] = n
            replacement = f"[{label}_{n}]"
            replacements[key] = replacement
        out.append(text[cursor : finding.char_start])
        out.append(replacement)
        cursor = finding.char_end
    out.append(text[cursor:])
    return "".join(out)
