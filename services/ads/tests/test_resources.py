import importlib.util
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
_spec = importlib.util.spec_from_file_location(
    "resources", Path(__file__).resolve().parents[1] / "app" / "resources.py")
resources = importlib.util.module_from_spec(_spec)
sys.modules["resources"] = resources
_spec.loader.exec_module(resources)

RES = resources.load_resources(ROOT / "deploy/opa/bundle/trustwatch/data.json")


@pytest.mark.parametrize("uri,expected", [
    ("/api/public", "public"),
    ("/api/public/info?x=1", "public"),
    ("/api/internal/docs", "internal"),
    ("/api/sensitive/payroll", "sensitive"),
    ("/api/admin/users", "admin"),
    ("/api/adminx", None),                 # prefix must end on a path boundary
    ("/api/public/../admin/users", "admin"),  # traversal cannot downgrade sensitivity
    ("/api/public/%2e%2e/admin", "admin"),
    ("//api/admin/users", "admin"),
    ("/", None),
])
def test_match(uri, expected):
    r = resources.match_resource(RES, uri)
    assert (r.id if r else None) == expected
