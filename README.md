# deepredact

Recursively redact secrets from nested Python data before logging or serialization.

`deepredact` is a tiny dependency-free utility for cleaning payloads that may contain passwords, API keys, tokens, cookies, or other secrets. It walks nested dictionaries, lists, tuples, sets, and dataclasses, replacing sensitive values with a placeholder.

## Why

Application logs often contain request payloads, headers, and config snippets. A single careless `logger.info(payload)` can leak credentials. `deepredact` gives you one small helper for making those payloads safer to print, store, or inspect.

## Features

- Recursive redaction for nested Python structures
- Case-insensitive secret key matching
- Configurable placeholder text
- Optional `keep_last` mode for preserving the last few characters of string secrets
- Dependency-free

## Installation

```bash
pip install deepredact
```

## Quick start

```python
from deepredact import redact

payload = {
    "email": "alice@example.com",
    "password": "super-secret",
    "headers": {
        "Authorization": "Bearer top-secret-token",
        "X-Request-ID": "req-123",
    },
}

safe_payload = redact(payload, keep_last=4)
print(safe_payload)
```

Output:

```python
{
    "email": "alice@example.com",
    "password": "***REDACTED***cret",
    "headers": {
        "Authorization": "***REDACTED***oken",
        "X-Request-ID": "req-123",
    },
}
```

## API

### `redact(value, keys=None, placeholder="***REDACTED***", keep_last=0)`

Convenience function for one-off use.

### `Redactor(keys=None, placeholder="***REDACTED***", keep_last=0)`

Reusable object for redacting multiple payloads with the same configuration.

```python
from deepredact import Redactor

redactor = Redactor(keys={"password", "dsn"}, placeholder="[hidden]", keep_last=2)

print(redactor.redact({"password": "super-secret"}))
# {'password': '[hidden]et'}
```

## Default secret keys

The built-in key list includes:

- `api_key`
- `apikey`
- `authorization`
- `cookie`
- `password`
- `passphrase`
- `private_key`
- `secret`
- `secret_key`
- `sessionid`
- `token`
- `x-api-key`

## Package architecture

```text
src/deepredact/
  __init__.py   # public exports and version
  core.py       # redaction engine and convenience function
tests/
  test_core.py  # unit coverage for core behavior
```

## Release checklist

- [x] Define MVP around recursive secret redaction
- [x] Ship a stable minimal API (`redact`, `Redactor`)
- [x] Add automated tests for nested structures and edge cases
- [x] Write README with examples and architecture notes
- [x] Add GitHub Actions test workflow
- [ ] Publish to PyPI

## Development

```bash
python -m pip install -U pip pytest hatchling
PYTHONPATH=src pytest
```

## Limitations

- Redaction is key-based; it does not inspect free-form string content for secrets.
- Custom objects are only converted automatically when they are dataclasses.
- Set ordering is not preserved, because Python sets are unordered.

## License

MIT
