# MyDataPass Audit Log Format (v1)

Every export is accompanied by an audit trail. The log is append-only: events are never updated or deleted. Clients receive their audit log together with the delivered package and can request it at any time during the engagement.

## Event record

Each event is a JSON object:

```json
{
  "event_type": "vault.export",
  "timestamp": "2026-06-12T14:30:00Z",
  "job_id": "exp_0000000000",
  "item_count": 4200,
  "sha256": "<plaintext digest of the affected package, when applicable>"
}
```

- `timestamp` — ISO 8601, UTC.
- `job_id` — opaque identifier of the export job; matches the identifier on the invoice and delivery notice.
- `sha256` — present on export events; matches `hash_sha256` in the delivered package, linking the audit trail to the exact payload.

## Event types

| Event | Meaning |
|---|---|
| `vault.connect` | API access to the source platform was established |
| `vault.sync` | Data was read from the source for the export job |
| `vault.export` | An encrypted package was produced and delivered |
| `permission.revoke` | API access was revoked (by client or automatically at job end) |

## What the audit log proves

- **When** data was accessed and exported, and **how much** (item counts).
- **What** was delivered — the `sha256` field binds each export event to the package the recipient can verify offline with the tooling in this repository.
- **That access ended** — every job's trail terminates with a `permission.revoke` event.
