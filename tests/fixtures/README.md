# Legacy dump fixtures

These archives were emitted by `ankurah-cli` 0.9.1, not assembled with the
0.10 codec. They freeze the real format-1 JSON records, protocol-0 event
hashes, LWW buffers, and Yrs updates used by the migration tests.

Both fixtures use this legacy model:

```rust
#[derive(Model, Debug, Serialize, Deserialize)]
pub struct MigratedRecord {
    body: String,
    #[active_type(LWW)]
    title: String,
}
```

- `0.9.1-migrated-record.akdump` contains a creation followed by one update
  that changes both backends.
- `0.9.1-concurrent-lww.akdump` contains two same-depth branches that compete
  for `title`; the winning protocol-0 event is deliberately preserved by the
  protocol migration even when the rewritten event IDs would reverse the
  tie.

Do not regenerate these with the current CLI: their purpose is to catch
accidental drift away from the published 0.9.1 format.
