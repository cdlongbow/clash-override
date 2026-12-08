import json
from pathlib import Path

import pytest

import merge_override as mo
import update_resources as ur


def test_resource_pins_file_loads():
    replacements = mo.load_resource_url_replacements()
    assert len(replacements) == 6
    assert any(
        old == "https://github.com/Zephyruso/zashboard/releases/latest/download/dist.zip"
        and new.endswith("/v3.30.0/dist.zip")
        for old, new in replacements
    )


def test_resource_pins_rejects_invalid_file(tmp_path: Path):
    path = tmp_path / "pins.json"
    path.write_text("{}", encoding="utf-8")
    with pytest.raises(mo.MergeError, match="resources"):
        mo.load_resource_url_replacements(path)


def test_fetch_resource_value_supports_commit_and_release(monkeypatch: pytest.MonkeyPatch):
    class Resp:
        def __init__(self, payload: dict):
            self.payload = payload

        def raise_for_status(self):
            return None

        def json(self):
            return self.payload

    payloads = iter([{"sha": "abc123"}, {"tag_name": "v1.2.3"}])
    monkeypatch.setattr(ur.requests, "get", lambda *_a, **_k: Resp(next(payloads)))
    assert ur.fetch_resource_value({"kind": "commit", "repo": "o/r", "ref": "main"}) == "abc123"
    assert ur.fetch_resource_value({"kind": "release", "repo": "o/r"}) == "v1.2.3"


def test_fetch_resource_value_sends_github_token(monkeypatch: pytest.MonkeyPatch):
    captured = {}

    class Resp:
        def raise_for_status(self):
            return None

        def json(self):
            return {"sha": "abc123"}

    def fake_get(_url, timeout, headers):
        captured["timeout"] = timeout
        captured["headers"] = headers
        return Resp()

    monkeypatch.setenv("GITHUB_TOKEN", "test-token")
    monkeypatch.setattr(ur.requests, "get", fake_get)
    assert ur.fetch_resource_value({"kind": "commit", "repo": "o/r", "ref": "main"}) == "abc123"
    assert captured["timeout"] == ur.REQUEST_TIMEOUT
    assert captured["headers"]["Authorization"] == "Bearer test-token"


def test_fetch_resource_value_retries_transient_errors(monkeypatch: pytest.MonkeyPatch):
    class Resp:
        def __init__(self, status_code: int, payload: dict):
            self.status_code = status_code
            self.payload = payload

        def raise_for_status(self):
            if self.status_code >= 400:
                raise ur.requests.HTTPError(f"HTTP {self.status_code}")

        def json(self):
            return self.payload

    responses = iter([Resp(503, {}), Resp(200, {"sha": "abc123"})])
    sleeps = []
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.setattr(ur.requests, "get", lambda *_a, **_k: next(responses))
    monkeypatch.setattr(ur.time, "sleep", sleeps.append)
    assert ur.fetch_resource_value({"kind": "commit", "repo": "o/r", "ref": "main"}) == "abc123"
    assert sleeps == [ur.REQUEST_RETRY_BACKOFF]


def test_fetch_resource_value_does_not_retry_not_found(monkeypatch: pytest.MonkeyPatch):
    class Resp:
        status_code = 404

        def raise_for_status(self):
            raise ur.requests.HTTPError("HTTP 404")

    calls = []

    def fake_get(*_args, **_kwargs):
        calls.append(True)
        return Resp()

    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.setattr(ur.requests, "get", fake_get)
    monkeypatch.setattr(ur.time, "sleep", lambda _seconds: None)
    with pytest.raises(ur.requests.HTTPError):
        ur.fetch_resource_value({"kind": "commit", "repo": "o/r", "ref": "main"})
    assert len(calls) == 1


def test_update_pins_writes_changed_values(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    path = tmp_path / "pins.json"
    path.write_text(
        json.dumps(
            {
                "resources": {
                    "demo": {
                        "kind": "commit",
                        "repo": "o/r",
                        "ref": "main",
                        "value": "old",
                        "source": "https://example.com/old/",
                        "target": "https://example.com/{value}/",
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(ur, "fetch_resource_value", lambda _item: "new")
    changed = ur.update_pins(path)
    assert changed == ["demo: old -> new"]
    assert json.loads(path.read_text(encoding="utf-8"))["resources"]["demo"]["value"] == "new"


def test_update_pins_keeps_file_when_unchanged(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    path = tmp_path / "pins.json"
    original = json.dumps(
        {
            "resources": {
                "demo": {
                    "kind": "commit",
                    "repo": "o/r",
                    "ref": "main",
                    "value": "same",
                    "source": "https://example.com/old/",
                    "target": "https://example.com/{value}/",
                }
            }
        }
    )
    path.write_text(original, encoding="utf-8")
    monkeypatch.setattr(ur, "fetch_resource_value", lambda _item: "same")
    assert ur.update_pins(path) == []
    assert path.read_text(encoding="utf-8") == original
