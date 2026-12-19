from pathlib import Path

import pytest

from racon.auth import (
    AuthConfig,
    AuthTier,
    Credential,
    build_candidates,
    load_wordlist,
)

ANON = [
    Credential("anonymous", "anonymous@example.com", AuthTier.ANON),
    Credential("anonymous", "", AuthTier.ANON),
]
DEFAULTS = [
    Credential("ftp", "ftp", AuthTier.DEFAULTS),
    Credential("admin", "admin", AuthTier.DEFAULTS),
]


def pairs(candidates):
    return [(credential.username, credential.password) for credential in candidates]


def test_none_tier_makes_no_candidates():
    config = AuthConfig(tier=AuthTier.NONE)
    assert build_candidates(config, anonymous=ANON, defaults=DEFAULTS) == []


def test_anon_tier_uses_only_anonymous_candidates():
    config = AuthConfig(tier=AuthTier.ANON)
    candidates = build_candidates(config, anonymous=ANON, defaults=DEFAULTS)
    assert pairs(candidates) == [
        ("anonymous", "anonymous@example.com"),
        ("anonymous", ""),
    ]
    assert all(credential.tier is AuthTier.ANON for credential in candidates)


def test_defaults_tier_adds_curated_defaults():
    config = AuthConfig(tier=AuthTier.DEFAULTS)
    candidates = build_candidates(config, anonymous=ANON, defaults=DEFAULTS)
    assert pairs(candidates) == [
        ("anonymous", "anonymous@example.com"),
        ("anonymous", ""),
        ("ftp", "ftp"),
        ("admin", "admin"),
    ]
    assert candidates[2].tier is AuthTier.DEFAULTS


def test_attempt_cap_truncates_in_order():
    config = AuthConfig(tier=AuthTier.DEFAULTS, max_attempts=3)
    candidates = build_candidates(config, anonymous=ANON, defaults=DEFAULTS)
    assert len(candidates) == 3
    assert pairs(candidates) == [
        ("anonymous", "anonymous@example.com"),
        ("anonymous", ""),
        ("ftp", "ftp"),
    ]


def test_wordlist_tier_uses_supplied_pairs_not_curated_defaults():
    config = AuthConfig(
        tier=AuthTier.WORDLIST,
        users=("alice", "bob"),
        passwords=("pw1", "pw2"),
        max_attempts=4,
    )
    candidates = build_candidates(
        config, anonymous=ANON[:1], defaults=DEFAULTS
    )
    assert pairs(candidates) == [
        ("anonymous", "anonymous@example.com"),
        ("alice", "pw1"),
        ("alice", "pw2"),
        ("bob", "pw1"),
    ]
    assert candidates[0].tier is AuthTier.ANON
    assert all(credential.tier is AuthTier.WORDLIST for credential in candidates[1:])
    assert all(credential.username not in {"ftp", "admin"} for credential in candidates)


def test_duplicate_credentials_are_tried_once():
    config = AuthConfig(
        tier=AuthTier.WORDLIST,
        users=("anonymous",),
        passwords=("anonymous@example.com", "x"),
    )
    candidates = build_candidates(
        config, anonymous=ANON[:1], defaults=DEFAULTS
    )
    assert pairs(candidates) == [
        ("anonymous", "anonymous@example.com"),
        ("anonymous", "x"),
    ]


@pytest.mark.parametrize(
    "kwargs",
    [
        {"max_attempts": 0},
        {"delay": -0.1},
        {"tier": AuthTier.WORDLIST},
        {"tier": AuthTier.WORDLIST, "users": ("alice",)},
    ],
)
def test_invalid_auth_config_is_rejected(kwargs):
    with pytest.raises(ValueError):
        AuthConfig(**kwargs)


def test_load_wordlist_strips_comments_blank_lines_and_duplicates(workdir: Path):
    users = workdir / "users.txt"
    users.write_text("# users\n alice \n\nbob\nalice\n  # comment\n", encoding="utf-8")
    assert load_wordlist(users) == ("alice", "bob")


def test_load_wordlist_rejects_empty_file(workdir: Path):
    empty = workdir / "empty.txt"
    empty.write_text("# only comments\n\n", encoding="utf-8")
    with pytest.raises(ValueError, match="empty"):
        load_wordlist(empty)

