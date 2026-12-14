"""Core local privacy detection, aliasing, firewall, and batch audit engine for hermes-plugin-hush."""

from .aliases import AliasError, AliasSession, AliasSessionManager, AliasStatus
from .category import BUILT_INS, normalize_label, placeholder, valid_category
from .detector import (
    MAX_TEXT_LENGTH,
    CustomTerm,
    Finding,
    RuleDetector,
    SsnPolicy,
    mask,
    utf16_len,
)
from .profiles import Categories, ProfileId, Profiles, get_profile_categories

__all__ = [
    "AliasError",
    "AliasSession",
    "AliasSessionManager",
    "AliasStatus",
    "BUILT_INS",
    "Categories",
    "CustomTerm",
    "Finding",
    "MAX_TEXT_LENGTH",
    "ProfileId",
    "Profiles",
    "RuleDetector",
    "SsnPolicy",
    "get_profile_categories",
    "mask",
    "normalize_label",
    "placeholder",
    "utf16_len",
    "valid_category",
]
