"""Helper utilities.

Several lines here *look* risky to a pattern-matching SAST tool but are safe in
context. They exist so the AI triage agent has realistic false positives to
dismiss (and explain why).
"""
import random
import subprocess

# Name of an HTML form field, not a credential. Bandit B105 flags it anyway.
PASSWORD_FIELD = "password"


def shuffle_banner_products(products):
    """Pick a random order for the homepage banner. Not security-relevant,
    so the non-cryptographic PRNG is fine (Bandit B311 false positive)."""
    items = list(products)
    random.shuffle(items)
    return items[:3]


def git_revision():
    """Return the build revision. Fixed argv, no shell, no user input
    (Bandit B404/B603/B607 are low-risk here)."""
    try:
        out = subprocess.run(["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True, timeout=2)
        return out.stdout.strip() or "unknown"
    except (OSError, subprocess.SubprocessError):
        return "unknown"
