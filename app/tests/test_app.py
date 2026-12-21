"""Unit tests for the ShopLite app (functional behaviour, not security)."""
import pytest

from app.main import app

TEST_PASSWORD = "hunter2"  # test fixture value - Bandit flags it, triage should dismiss it


@pytest.fixture
def client():
    app.config["TESTING"] = True
    return app.test_client()


def test_health(client):
    assert client.get("/health").get_json() == {"status": "ok"}


def test_safe_search_finds_products(client):
    names = [p["name"] for p in client.get("/products/search-safe?q=Lap").get_json()]
    assert names == ["Laptop"]


def test_safe_search_hides_internal_items(client):
    names = [p["name"] for p in client.get("/products/search-safe?q=' OR '1'='1").get_json()]
    assert names == []


def test_greet_safe_escapes(client):
    body = client.get("/greet-safe?name=<b>x</b>").get_data(as_text=True)
    assert "<b>" not in body and "&lt;b&gt;" in body
