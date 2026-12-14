"""Batch file and directory privacy auditor (`hush_audit`).

Walks files/directories locally, respects `.gitignore` and binary/size limits,
and returns a structured, secret-free JSON report with line/column spans and
masked context snippets (never raw sensitive values).
"""

from __future__ import annotations

import fnmatch
import os
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

from .aliases import AliasSession
from .detector import CustomTerm, Finding, RuleDetector, SsnPolicy
from .profiles import ProfileId, get_profile_categories

DEFAULT_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "__pycache__",
        "node_modules",
        ".venv",
        "venv",
        "target",
        "dist",
        "build",
        ".mypy_cache",
        ".pytest_cache",
    }
)
DEFAULT_MAX_FILE_BYTES = 1_048_576  # 1 MiB
DEFAULT_MAX_FILES = 1000
DEFAULT_MAX_FINDINGS = 500
_SNIPPET_MAX_CHARS = 160


@dataclass(frozen=True)
class _GitignoreRule:
    pattern: str
    negated: bool
    dir_only: bool
    anchored: bool


def _load_gitignore(root: Path) -> list[_GitignoreRule]:
    gi = root / ".gitignore"
    if not gi.is_file():
        return []
    rules: list[_GitignoreRule] = []
    try:
        lines = gi.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        negated = line.startswith("!")
        if negated:
            line = line[1:]
        dir_only = line.endswith("/")
        if dir_only:
            line = line.rstrip("/")
        anchored = line.startswith("/")
        if anchored:
            line = line.lstrip("/")
        if not line:
            continue
        rules.append(
            _GitignoreRule(
                pattern=line,
                negated=negated,
                dir_only=dir_only,
                anchored=anchored,
            )
        )
    return rules


def _is_gitignored(rel_posix: str, is_dir: bool, rules: Sequence[_GitignoreRule]) -> bool:
    ignored = False
    name = rel_posix.rsplit("/", 1)[-1]
    for rule in rules:
        if rule.dir_only and not is_dir:
            # Also match descendants under an ignored directory pattern.
            parts = rel_posix.split("/")[:-1]
            matched = any(fnmatch.fnmatch(p, rule.pattern) for p in parts)
        elif rule.anchored or "/" in rule.pattern:
            matched = fnmatch.fnmatch(rel_posix, rule.pattern) or fnmatch.fnmatch(
                rel_posix, f"{rule.pattern}/*"
            )
        else:
            matched = fnmatch.fnmatch(name, rule.pattern) or fnmatch.fnmatch(
                rel_posix, rule.pattern
            )
        if matched:
            ignored = not rule.negated
    return ignored


def _is_binary_bytes(sample: bytes) -> bool:
    return b"\x00" in sample


def _check_hermes_file_safety(target: Path) -> None:
    """Use Hermes's built-in file safety guard when running inside Hermes."""
    try:
        from agent.file_safety import raise_if_read_blocked

        raise_if_read_blocked(str(target))
    except ImportError:
        return


def _line_col_index(text: str) -> list[int]:
    """Return sorted start offsets of every line in ``text``."""
    starts = [0]
    pos = 0
    while True:
        nl = text.find("\n", pos)
        if nl == -1:
            break
        starts.append(nl + 1)
        pos = nl + 1
    return starts


def _offset_to_line_col(line_starts: Sequence[int], offset: int) -> tuple[int, int]:
    lo, hi = 0, len(line_starts) - 1
    while lo <= hi:
        mid = (lo + hi) // 2
        if line_starts[mid] <= offset:
            lo = mid + 1
        else:
            hi = mid - 1
    line_idx = max(0, hi)
    return line_idx + 1, (offset - line_starts[line_idx]) + 1


def _masked_line_snippet(
    line_text: str,
    line_start_offset: int,
    findings_on_line: Sequence[Finding],
    session: AliasSession,
) -> str:
    """Mask every finding on ``line_text`` so no raw secret can appear in context."""
    clean_line = line_text.rstrip("\r\n")
    local_findings: list[Finding] = []
    for f in findings_on_line:
        rel_start = max(0, f.char_start - line_start_offset)
        rel_end = min(len(clean_line), f.char_end - line_start_offset)
        if rel_end <= rel_start:
            continue
        local_findings.append(
            Finding(
                id=0,
                kind=f.kind,
                custom_label=f.custom_label,
                start=0,
                end=0,
                reason=f.reason,
                char_start=rel_start,
                char_end=rel_end,
            )
        )
    if not local_findings:
        return clean_line[:_SNIPPET_MAX_CHARS]

    # Recompute exact UTF-16 offsets on the single line slice for AliasSession.
    from .detector import utf16_len

    local_findings.sort(key=lambda item: item.char_start)
    cursor = 0
    u16 = 0
    for lf in local_findings:
        u16 += utf16_len(clean_line[cursor : lf.char_start])
        lf.start = u16
        lf.id = u16
        u16 += utf16_len(clean_line[lf.char_start : lf.char_end])
        lf.end = u16
        cursor = lf.char_end

    masked = session.mask_text(clean_line, local_findings)
    if len(masked) > _SNIPPET_MAX_CHARS:
        return masked[: _SNIPPET_MAX_CHARS - 3] + "..."
    return masked


def audit_path(
    path: str | Path,
    *,
    detector: RuleDetector | None = None,
    profile: str = ProfileId.AI_PROMPTS.value,
    ssn_policy: str | SsnPolicy = SsnPolicy.CONSERVATIVE,
    custom_terms: Sequence[CustomTerm] = (),
    include_globs: Sequence[str] = (),
    exclude_globs: Sequence[str] = (),
    respect_gitignore: bool = True,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_files: int = DEFAULT_MAX_FILES,
    max_findings: int = DEFAULT_MAX_FINDINGS,
    include_masked_context: bool = True,
) -> dict[str, Any]:
    """Audit a file or directory tree locally and return a secret-free report."""
    target = Path(path).expanduser().resolve()
    _check_hermes_file_safety(target)
    if not target.exists():
        raise FileNotFoundError(f"Path does not exist: {target}")

    det = detector or RuleDetector()
    categories = get_profile_categories(profile)
    effective_ssn = (
        SsnPolicy.POSSIBLE
        if profile == ProfileId.STRICT.value
        else (SsnPolicy(ssn_policy) if isinstance(ssn_policy, str) else ssn_policy)
    )

    is_single_file = target.is_file()
    root = target.parent if is_single_file else target
    gi_rules = _load_gitignore(root) if (respect_gitignore and not is_single_file) else []

    files_to_scan: list[Path] = []
    skipped_ignored = 0
    truncated_file_limit = False

    if is_single_file:
        files_to_scan.append(target)
    else:
        for dirpath, dirnames, filenames in os.walk(root):
            dir_path = Path(dirpath)
            rel_dir = dir_path.relative_to(root).as_posix()
            # Prune skipped directories in place in deterministic sorted order.
            kept_dirs: list[str] = []
            for d in sorted(dirnames):
                rel_child = d if rel_dir == "." else f"{rel_dir}/{d}"
                if respect_gitignore and (
                    d in DEFAULT_SKIP_DIRS or _is_gitignored(rel_child, True, gi_rules)
                ):
                    skipped_ignored += 1
                    continue
                kept_dirs.append(d)
            dirnames[:] = kept_dirs

            for fname in sorted(filenames):
                fpath = dir_path / fname
                rel_posix = fpath.relative_to(root).as_posix()
                if respect_gitignore and _is_gitignored(rel_posix, False, gi_rules):
                    skipped_ignored += 1
                    continue
                if include_globs and not any(
                    fnmatch.fnmatch(rel_posix, g) or fnmatch.fnmatch(fname, g)
                    for g in include_globs
                ):
                    continue
                if exclude_globs and any(
                    fnmatch.fnmatch(rel_posix, g) or fnmatch.fnmatch(fname, g)
                    for g in exclude_globs
                ):
                    skipped_ignored += 1
                    continue
                if len(files_to_scan) >= max_files:
                    truncated_file_limit = True
                    break
                files_to_scan.append(fpath)
            if truncated_file_limit:
                break

    scanned_files = 0
    skipped_binary = 0
    skipped_too_large = 0
    skipped_unreadable = 0
    files_with_findings = 0
    totals_by_kind: Counter[str] = Counter()
    report_findings: list[dict[str, Any]] = []
    truncated_findings = False

    # Use a fresh ephemeral AliasSession per audit so context snippets stay consistent
    # within the report without mutating the live firewall session.
    audit_session = AliasSession(active=True)

    for fpath in files_to_scan:
        try:
            _check_hermes_file_safety(fpath)
            stat = fpath.stat()
        except Exception:
            skipped_unreadable += 1
            continue
        if stat.st_size > max_file_bytes:
            skipped_too_large += 1
            continue
        try:
            raw_bytes = fpath.read_bytes()
        except OSError:
            skipped_unreadable += 1
            continue
        if _is_binary_bytes(raw_bytes[:8192]):
            skipped_binary += 1
            continue
        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            skipped_binary += 1
            continue

        scanned_files += 1
        all_matches = det.detect(text, policy=effective_ssn, custom_terms=custom_terms)
        active = [f for f in all_matches if categories.includes(f.kind)]
        if not active:
            continue

        files_with_findings += 1
        line_starts = _line_col_index(text)
        lines = text.splitlines(keepends=True) if include_masked_context else []

        # Group findings by every spanned line so multiline secrets (e.g. PEM keys)
        # are masked on any line where another finding might also appear.
        findings_by_line: dict[int, list[Finding]] = {}
        finding_coords: list[tuple[Finding, int, int]] = []
        for f in active:
            line_no, col_no = _offset_to_line_col(line_starts, f.char_start)
            end_line_no, _ = _offset_to_line_col(line_starts, max(f.char_start, f.char_end - 1))
            finding_coords.append((f, line_no, col_no))
            for ln in range(line_no, end_line_no + 1):
                findings_by_line.setdefault(ln, []).append(f)

        rel_display = fpath.name if is_single_file else fpath.relative_to(root).as_posix()

        for f, line_no, col_no in finding_coords:
            totals_by_kind[f.kind] += 1
            if len(report_findings) >= max_findings:
                truncated_findings = True
                continue
            entry: dict[str, Any] = {
                "file": rel_display,
                "line": line_no,
                "col": col_no,
                "kind": f.kind,
                "reason": f.reason,
            }
            if f.custom_label:
                entry["label"] = f.custom_label
            if include_masked_context and 1 <= line_no <= len(lines):
                entry["masked_line"] = _masked_line_snippet(
                    lines[line_no - 1],
                    line_starts[line_no - 1],
                    findings_by_line[line_no],
                    audit_session,
                )
            report_findings.append(entry)

    return {
        "target": str(target),
        "profile": profile,
        "scanned_files": scanned_files,
        "skipped_binary": skipped_binary,
        "skipped_too_large": skipped_too_large,
        "skipped_ignored": skipped_ignored,
        "skipped_unreadable": skipped_unreadable,
        "files_with_findings": files_with_findings,
        "totals_by_kind": dict(sorted(totals_by_kind.items())),
        "total_findings": sum(totals_by_kind.values()),
        "truncated_file_limit": truncated_file_limit,
        "truncated_findings": truncated_findings,
        "findings": report_findings,
    }
