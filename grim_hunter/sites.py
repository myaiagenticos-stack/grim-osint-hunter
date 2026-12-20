"""Site database loading, validation and filtering for GRIM OSINT Hunter.

The bundled database (``data/sites.json``) is a curated list of well-known
public profile URL patterns.  Each entry is a dict::

    {
        "name": "GitHub",                    # unique, human readable
        "category": "dev",                   # free-form category label
        "url": "https://github.com/{username}",
        "method": "status",                  # "status" | "marker" | "redirect"
        "marker_found": "...",               # optional (marker method)
        "marker_missing": "...",             # optional (marker method)
        "error_codes": [404],                # optional, treated as not_found
    }

Detection methods
-----------------
``status``
    Rely on the HTTP status code (404 / ``error_codes`` => not found).
``marker``
    The site answers HTTP 200 even for missing users, so the body must be
    inspected for ``marker_missing`` (soft-404 text) and/or
    ``marker_found`` (text only present on a real profile).
``redirect``
    A missing profile redirects (typically to a login or home page)
    instead of returning a 404.

Zero dependencies: standard library only (Python 3.11+).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Iterable, Union
from urllib.parse import urlparse

__all__ = ["load_sites", "validate_sites", "filter_sites", "VALID_METHODS"]

VALID_METHODS = ("status", "marker", "redirect")

_REQUIRED_FIELDS = ("name", "category", "url", "method")
_OPTIONAL_FIELDS = ("marker_found", "marker_missing", "error_codes")


def _bundled_path() -> Path:
    """Return the path of the bundled ``sites.json``.

    Prefers ``importlib.resources`` (works for installed wheels) and
    falls back to a path relative to this file (source checkout).
    """
    try:
        from importlib import resources

        resource = resources.files(__package__).joinpath("data", "sites.json")
        path = Path(str(resource))
        if path.is_file():
            return path
    except Exception:  # pragma: no cover - resources unavailable / odd env
        pass
    return Path(__file__).resolve().parent / "data" / "sites.json"


def load_sites(path: Union[str, Path, None] = None) -> list[dict]:
    """Load the site database and return it as a list of dicts.

    Parameters
    ----------
    path:
        Optional path to a JSON file.  When ``None`` (default) the
        bundled ``grim_hunter/data/sites.json`` is loaded.

    The JSON file may contain either a top-level list of entries or an
    object with a ``"sites"`` key holding that list.

    Raises
    ------
    FileNotFoundError
        If the file does not exist.
    ValueError
        If the JSON does not contain a list of site entries.
    """
    file_path = Path(path) if path is not None else _bundled_path()
    with file_path.open("r", encoding="utf-8") as handle:
        data = json.load(handle)

    if isinstance(data, dict):
        data = data.get("sites")
    if not isinstance(data, list):
        raise ValueError(
            f"{file_path}: expected a JSON list of sites "
            "(or an object with a 'sites' list)"
        )
    # Return plain dict copies so callers cannot mutate shared state.
    return [dict(entry) if isinstance(entry, dict) else entry for entry in data]


def validate_sites(sites: Iterable[dict]) -> list[str]:
    """Validate site entries, returning a list of human-readable errors.

    An empty list means the database is valid.  Checks:

    * every entry is a dict with the required fields and no unknown ones;
    * names are non-empty strings and unique (case-insensitive);
    * categories are non-empty strings;
    * URLs are ``https://`` templates containing ``{username}``;
    * methods are one of ``status`` / ``marker`` / ``redirect``;
    * ``marker`` entries define ``marker_found`` and/or ``marker_missing``;
    * markers, when present, are non-empty strings;
    * ``error_codes``, when present, is a list of HTTP status ints.
    """
    errors: list[str] = []

    if isinstance(sites, (str, bytes)) or not isinstance(sites, Iterable):
        return ["sites must be an iterable of dicts"]

    seen_names: dict[str, int] = {}

    for index, entry in enumerate(sites):
        label = f"entry {index}"
        if not isinstance(entry, dict):
            errors.append(f"{label}: not a dict")
            continue

        name = entry.get("name")
        if isinstance(name, str) and name.strip():
            label = f"entry {index} ({name!r})"

        for field in _REQUIRED_FIELDS:
            if field not in entry:
                errors.append(f"{label}: missing required field {field!r}")
        for field in entry:
            if field not in _REQUIRED_FIELDS and field not in _OPTIONAL_FIELDS:
                errors.append(f"{label}: unknown field {field!r}")

        # name ---------------------------------------------------------
        if "name" in entry:
            if not isinstance(name, str) or not name.strip():
                errors.append(f"{label}: 'name' must be a non-empty string")
            else:
                key = name.strip().lower()
                if key in seen_names:
                    errors.append(
                        f"{label}: duplicate name {name!r} "
                        f"(first seen at entry {seen_names[key]})"
                    )
                else:
                    seen_names[key] = index

        # category -----------------------------------------------------
        if "category" in entry:
            category = entry["category"]
            if not isinstance(category, str) or not category.strip():
                errors.append(f"{label}: 'category' must be a non-empty string")

        # url ----------------------------------------------------------
        if "url" in entry:
            url = entry["url"]
            if not isinstance(url, str) or not url.strip():
                errors.append(f"{label}: 'url' must be a non-empty string")
            else:
                if "{username}" not in url:
                    errors.append(
                        f"{label}: 'url' template must contain '{{username}}'"
                    )
                parsed = urlparse(url.replace("{username}", "username"))
                if parsed.scheme != "https":
                    errors.append(f"{label}: 'url' must use https, got {url!r}")
                if not parsed.netloc:
                    errors.append(f"{label}: 'url' has no host: {url!r}")
                if any(ch.isspace() for ch in url):
                    errors.append(f"{label}: 'url' must not contain whitespace")

        # method -------------------------------------------------------
        method = entry.get("method")
        if "method" in entry and method not in VALID_METHODS:
            errors.append(
                f"{label}: 'method' must be one of {VALID_METHODS}, "
                f"got {method!r}"
            )

        # markers ------------------------------------------------------
        for field in ("marker_found", "marker_missing"):
            if field in entry:
                value = entry[field]
                if not isinstance(value, str) or not value:
                    errors.append(f"{label}: {field!r} must be a non-empty string")
        if method == "marker" and not (
            entry.get("marker_found") or entry.get("marker_missing")
        ):
            errors.append(
                f"{label}: method 'marker' requires 'marker_found' "
                "and/or 'marker_missing'"
            )

        # error_codes --------------------------------------------------
        if "error_codes" in entry:
            codes = entry["error_codes"]
            if not isinstance(codes, list) or not codes:
                errors.append(
                    f"{label}: 'error_codes' must be a non-empty list of ints"
                )
            else:
                for code in codes:
                    # bool is a subclass of int; reject it explicitly.
                    if isinstance(code, bool) or not isinstance(code, int):
                        errors.append(
                            f"{label}: 'error_codes' entries must be ints, "
                            f"got {code!r}"
                        )
                    elif not 100 <= code <= 999:
                        # 100-599 are standard; some sites use non-standard
                        # 3-digit codes (e.g. LinkedIn's 999), so allow those.
                        errors.append(
                            f"{label}: 'error_codes' entry {code} is not a "
                            "valid HTTP status code"
                        )

    return errors


def filter_sites(
    sites: Iterable[dict],
    categories: Union[str, Iterable[str], None] = None,
) -> list[dict]:
    """Return the sites whose category is in ``categories``.

    ``categories=None`` returns every site (as a new list).  A single
    string is treated as one category.  Matching is case-insensitive
    and surrounding whitespace is ignored.  Unknown categories simply
    match nothing.
    """
    site_list = list(sites)
    if categories is None:
        return site_list
    if isinstance(categories, str):
        categories = [categories]
    wanted = {str(cat).strip().lower() for cat in categories if str(cat).strip()}
    if not wanted:
        return []
    return [
        site
        for site in site_list
        if isinstance(site, dict)
        and str(site.get("category", "")).strip().lower() in wanted
    ]
