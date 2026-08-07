# ankurah-cli

`ankurah-cli` installs the `ak` binary for portable Ankurah maintenance
operations.

Dump and load currently support PostgreSQL, SQLite, and Sled. IndexedDB is
not included because the native CLI cannot open a browser's IndexedDB store.

Every durable node using the source or target must be stopped before a dump
or load. The CLI requires an explicit confirmation flag so this operational
precondition cannot be missed accidentally.

## Current-format backups

Use the `ak` version from the same Ankurah minor release as the database being
dumped. A 0.10 `ak` writes archive format 2 (protocol generation 1):

```sh
ak dump --all-durable-nodes-stopped --file backup.akdump postgres
ak dump --all-durable-nodes-stopped --file backup.akdump sqlite --path app.sqlite
ak dump --all-durable-nodes-stopped --file backup.akdump sled --path data

ak validate --file backup.akdump

ak load --all-durable-nodes-stopped --file backup.akdump sqlite --path restored.sqlite
```

For PostgreSQL, `DATABASE_URL` supplies the connection string unless
`--database-url` is passed after the `postgres` subcommand. The variable's
value is hidden from command help and parser diagnostics.

Load accepts only a target containing no Ankurah events or states. Other
database objects do not make a PostgreSQL or SQLite target nonempty. `ak
validate` checks the checksum, version, record encodings, memberships, and
causal graph. Load then
replays each current-format event history and requires the rebuilt raw state to
match before records are written. An actual destination storage failure can
still leave a partial target; discard that target, fix the failure, and load
again into a new blank target.

## Migrating 0.9.x to 0.10.x

Create the archive with `ak` 0.9.1, then load it with the 0.10 `ak`. The loader
detects archive format 1 automatically; it does not open a 0.9 database with
0.10 storage-engine code.

```sh
# While the 0.9.1 CLI is installed:
ak dump --all-durable-nodes-stopped --file v0.9.akdump sqlite --path app-v0.9.sqlite

# After installing the 0.10 CLI:
ak validate --file v0.9.akdump
ak load --all-durable-nodes-stopped --file v0.9.akdump sqlite --path app-v0.10.sqlite
```

The migration accepts only a blank 0.10 target. It creates a fresh 0.10 system
catalog, registers one model shell for every legacy collection label, rewrites
event IDs and parent clocks, and rebuilds every state by replaying the
translated event DAG. Yrs state is reconstructed by replay. Because rewritten
IDs can change an equal-depth LWW tie, the migration adds one final LWW
reconciliation event per entity that has LWW values, parented on the translated
frontier, and verifies that all logical materialized values match the 0.9
state. The old `_ankurah_system` records are replaced rather than copied.

Translation is completed in a temporary SQLite staging database before the
destination is opened. Allow temporary disk space for the archive spool and a
complete 0.10 staging copy. The CLI uses the operating system's temporary
directory; point `TMPDIR` at a sufficiently large, access-controlled volume
when migrating a large database.

The application does not have to pre-register its models. Its first 0.10 model
registration finds the shell by the old collection label, reuses that model ID,
and fills in the property definitions.

Protocol translation invalidates attestations because event IDs and payloads
change. A format-1 archive containing any attestation is refused by default.
If discarding those attestations is acceptable, opt in explicitly:

```sh
ak load --all-durable-nodes-stopped --drop-attestations \
  --file v0.9.akdump sqlite --path app-v0.10.sqlite
```

## Archive handling

An archive contains the application's raw event history and logical state.
Treat it as sensitive data: restrict file permissions, transport, retention,
and logs accordingly. Format 1, written by the 0.9 CLI, is checksummed JSONL.
Format 2 uses a fixed magic/version prefix and length-framed CBOR records; raw
identifiers, causal clocks, operation diffs, state buffers, and attestations
are encoded as byte strings rather than base64 text. The SHA-256 checksum
covers the format prefix and all records before the final summary. It detects
truncation or modification; it does not encrypt the archive or prove who
created it. Dumps intentionally exclude storage-engine materialized columns,
which are rebuilt on load.

Portability targets the data shapes accepted by all three native engines.
Collection and property names must fit PostgreSQL identifiers and use letters,
numbers, `_`, `.`, or `:`; storage-specific names or value layouts outside
that intersection are refused rather than producing an archive another engine
cannot load.

## Releasing

Pushing a tag named `ankurah-cli-v<version>` publishes that exact crate
version to crates.io after verifying the tag against `Cargo.toml`. Repository
secret `CARGO_REGISTRY_TOKEN` must contain a crates.io token authorized only
for `ankurah-cli`.
