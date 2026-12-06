"""Resource catalogue: maps a request path to a protected resource id.

The same data.json is loaded by OPA (data.trustwatch.resources), so there is a
single source of truth for prefixes, sensitivity and permitted roles.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import unquote
import posixpath


@dataclass(frozen=True)
class Resource:
    id: str
    prefix: str
    sensitivity: int


def load_resources(path: str | Path) -> list[Resource]:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))["resources"]
    res = [Resource(k, v["prefix"].rstrip("/"), int(v["sensitivity"])) for k, v in raw.items()]
    # longest prefix first so /api/admin/x never matches a shorter prefix by accident
    return sorted(res, key=lambda r: len(r.prefix), reverse=True)


def normalize_path(uri: str) -> str:
    """Strip query, decode %-escapes and collapse ../ so /api/public/../admin
    cannot be classified as a public resource."""
    # not urlsplit(): it would read "//api/admin" as host "api" + path "/admin"
    raw = uri.split("#", 1)[0].split("?", 1)[0]
    path = unquote(raw) or "/"
    norm = posixpath.normpath(path)
    if norm.startswith("//"):
        norm = "/" + norm.lstrip("/")
    return norm


def match_resource(resources: list[Resource], uri: str) -> Resource | None:
    path = normalize_path(uri)
    for r in resources:
        if path == r.prefix or path.startswith(r.prefix + "/"):
            return r
    return None
