# audit-event-schema

A strict audit event model with canonical JSON: who did what to which target with what outcome, with validated fields, UTC millisecond time, and refusal of sensitive attribute names.

## Installation

```bash
pip install git+https://github.com/Trysac/u163-audit-event-schema.git
```

For development, clone the repository and run `uv sync`.

## Usage

```python
from datetime import datetime, timezone

from audit_event_schema import Actor, Target, new_event, to_json

evt = new_event(
    actor=Actor("user", "u-1"),
    action="invoice.update",
    target=Target("invoice", "inv-9"),
    outcome="success",
    clock=lambda: datetime(2026, 11, 6, 12, 0, 0, 123456, tzinfo=timezone.utc),
    id_factory=lambda: "evt-1",
)
print(to_json(evt))
```

## Public API

- `Actor`, `Target`, `AuditEvent`: frozen dataclasses.
- `new_event`, `to_json`, `from_json`: factory and canonical encoding.
- `JSON_SCHEMA`: JSON Schema (Draft 2020-12) for the wire format.
- `AuditEventError` (a `ValueError` subclass) with `ErrorCode` for validation failures.

## Why not free-form structured logs?

Free-form logs have no fixed shape. This package enforces a strict, versioned event shape with a canonical encoding, so every service parses and consumes events the same way.

## Development

```bash
uv sync
uv run python scripts/check.py
```

## License

MIT. See [LICENSE](LICENSE). Security notes are in [docs/SECURITY.md](docs/SECURITY.md).
