from dataclasses import dataclass

import pytest

from deepredact import DEFAULT_SECRET_KEYS, Redactor, redact


@dataclass
class Credentials:
    username: str
    password: str


def test_default_keys_are_non_empty():
    assert "password" in DEFAULT_SECRET_KEYS
    assert "token" in DEFAULT_SECRET_KEYS


def test_redacts_nested_mappings_and_lists():
    payload = {
        "user": "alice",
        "password": "super-secret",
        "meta": {
            "token": "abc123",
            "items": [
                {"api_key": "key-1"},
                {"value": 3},
            ],
        },
    }

    result = redact(payload)

    assert result == {
        "user": "alice",
        "password": "***REDACTED***",
        "meta": {
            "token": "***REDACTED***",
            "items": [
                {"api_key": "***REDACTED***"},
                {"value": 3},
            ],
        },
    }


def test_matching_is_case_insensitive():
    payload = {"Authorization": "Bearer 123", "Password": "x"}

    result = redact(payload)

    assert result["Authorization"] == "***REDACTED***"
    assert result["Password"] == "***REDACTED***"


def test_keep_last_preserves_string_suffix():
    result = redact({"token": "abcdef123456"}, keep_last=4)

    assert result["token"] == "***REDACTED***3456"


def test_short_strings_do_not_leak_when_keep_last_exceeds_length():
    result = redact({"token": "abc"}, keep_last=6)

    assert result["token"] == "***REDACTED***"


def test_non_string_secret_values_use_placeholder():
    result = redact({"token": 12345, "meta": {"password": True}})

    assert result["token"] == "***REDACTED***"
    assert result["meta"]["password"] == "***REDACTED***"


def test_dataclasses_are_supported():
    result = redact(Credentials(username="alice", password="secret"))

    assert result == {"username": "alice", "password": "***REDACTED***"}


def test_custom_keys_can_be_provided():
    payload = {"dsn": "postgres://secret", "token": "leave-me"}

    result = redact(payload, keys={"dsn"})

    assert result["dsn"] == "***REDACTED***"
    assert result["token"] == "leave-me"


def test_redactor_reuse_is_supported():
    redactor = Redactor(keys={"pin"}, placeholder="[hidden]", keep_last=2)

    first = redactor.redact({"pin": "123456"})
    second = redactor.redact({"pin": "9988"})

    assert first["pin"] == "[hidden]56"
    assert second["pin"] == "[hidden]88"


def test_negative_keep_last_raises():
    with pytest.raises(ValueError):
        Redactor(keep_last=-1)
