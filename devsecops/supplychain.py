"""Supply-chain heuristics: typosquat detection against popular PyPI names."""
from __future__ import annotations

from .common import DATA, normalize_name


def _distance(a: str, b: str) -> int:
    """Damerau-Levenshtein (optimal string alignment) distance."""
    d = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) + 1):
        d[i][0] = i
    for j in range(len(b) + 1):
        d[0][j] = j
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[len(a)][len(b)]


def popular_packages() -> list[str]:
    lines = (DATA / "popular-packages.txt").read_text(encoding="utf-8").splitlines()
    return [normalize_name(x) for x in lines if x.strip() and not x.startswith("#")]


def find_typosquats(components: list[dict]) -> list[dict]:
    popular = popular_packages()
    popular_set = set(popular)
    hits = []
    for c in components:
        name = c["name"]
        if name in popular_set:
            continue
        for p in popular:
            if abs(len(p) - len(name)) > 2 or len(p) < 4:
                continue
            dist = _distance(name, p)
            stripped = name.replace("-", "")
            if dist <= (1 if len(p) <= 6 else 2) or stripped == p.replace("-", "") or stripped in (p + "s", p + "3", "python" + p):
                hits.append({"package": name, "version": c.get("version"), "looks_like": p, "distance": dist})
                break
    return hits
