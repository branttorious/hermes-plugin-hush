"""Category selection profiles for Hush detection and redaction.

Ported from Hush's profile definitions (`profiles.rs`), extended with
Hermes-oriented presets (`secrets_only`, `strict`).
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Iterable, Protocol


class _HasKind(Protocol):
    id: int
    kind: str


class ProfileId(str, Enum):
    AI_PROMPTS = "ai_prompts"
    SECRETS_ONLY = "secrets_only"
    STRICT = "strict"
    SUPPORT_TICKETS = "support_tickets"
    PUBLIC_SHARING = "public_sharing"


@dataclass(frozen=True)
class Categories:
    email: bool = True
    ssn: bool = True
    card: bool = True
    phone: bool = True
    secret: bool = True
    name: bool = True
    address: bool = True
    custom: bool = True

    def includes(self, kind: str) -> bool:
        mapping = {
            "EMAIL": self.email,
            "SSN": self.ssn,
            "CARD": self.card,
            "PHONE": self.phone,
            "SECRET": self.secret,
            "NAME": self.name,
            "ADDRESS": self.address,
            "CUSTOM": self.custom,
        }
        return mapping.get(kind, False)

    def selections(self, findings: Iterable[_HasKind]) -> list[int]:
        return [f.id for f in findings if self.includes(f.kind)]


_PRESETS: dict[ProfileId, Categories] = {
    ProfileId.AI_PROMPTS: Categories(),
    ProfileId.SECRETS_ONLY: Categories(
        email=False,
        ssn=True,
        card=True,
        phone=False,
        secret=True,
        name=False,
        address=False,
        custom=True,
    ),
    ProfileId.STRICT: Categories(),
    ProfileId.SUPPORT_TICKETS: Categories(),
    ProfileId.PUBLIC_SHARING: Categories(),
}


def get_profile_categories(profile: str | ProfileId) -> Categories:
    """Return the category toggle mask for the given profile name."""
    if isinstance(profile, str):
        try:
            profile_id = ProfileId(profile.strip().lower())
        except ValueError:
            profile_id = ProfileId.AI_PROMPTS
    else:
        profile_id = profile
    return _PRESETS.get(profile_id, Categories())


@dataclass
class Profiles:
    active: ProfileId = ProfileId.AI_PROMPTS
    ai_prompts: Categories = Categories()
    secrets_only: Categories = _PRESETS[ProfileId.SECRETS_ONLY]
    strict: Categories = Categories()
    support_tickets: Categories = Categories()
    public_sharing: Categories = Categories()

    def categories(self) -> Categories:
        return getattr(self, self.active.value)
