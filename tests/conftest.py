import os

import httpx
import pytest

from twlib import ALICE, BOB, CAROL, login

APP = os.getenv("TW_APP_URL", "http://app.tw.lab")


@pytest.fixture(scope="session")
def app_url() -> str:
    return APP


@pytest.fixture(scope="session")
def tokens():
    """One login per lab user, shared by the whole test session."""
    return {u.username: login(u) for u in (ALICE, BOB, CAROL)}


@pytest.fixture
def http():
    with httpx.Client(timeout=10.0, headers={"User-Agent": "TrustWatch-Test/1.0"}) as c:
        yield c
