use std::{io::Cursor, path::Path, sync::Arc};

extern crate ankurah_0_10 as ankurah;

use ankurah::{policy::DEFAULT_CONTEXT as c, Model, Node, PermissiveAgent};
use ankurah_cli::dump::{dump, load, prepare, validate, DumpError, DUMP_FORMAT_VERSION};
use ankurah_core_0_10::storage::{StorageDump, StorageEngine};
use ankurah_proto_0_10::{CollectionId, EntityId};
use ankurah_storage_sled_0_10::SledStorageEngine;
use ankurah_storage_sqlite_0_10::SqliteStorageEngine;
use anyhow::Result;
use futures_util::{pin_mut, StreamExt};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Model, Debug, Serialize, Deserialize)]
pub struct Album {
    name: String,
    year: String,
}

#[tokio::test]
async fn sqlite_and_sled_round_trip_without_materialized_values() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let source = Arc::new(SqliteStorageEngine::open(directory.path().join("source.sqlite")).await?);
    let album_id = populate(source.clone()).await?;

    let dump_file = directory.path().join("sqlite.akdump");
    let summary = dump(source.as_ref(), "sqlite", &dump_file).await?;
    assert_eq!(validate(&dump_file)?, summary);
    assert_eq!(prepare(&dump_file)?.format_version(), DUMP_FORMAT_VERSION);
    assert_binary_record_encoding(&dump_file)?;
    assert!(matches!(dump(source.as_ref(), "sqlite", &dump_file).await, Err(DumpError::OutputExists(_))));

    let sled = Arc::new(SledStorageEngine::with_path(directory.path().join("target-sled"))?);
    assert_eq!(load(sled.clone(), &dump_file).await?, summary);
    assert!(matches!(load(sled.clone(), &dump_file).await, Err(DumpError::TargetNotEmpty)));
    compare_entity(source.as_ref(), sled.as_ref(), album_id).await?;
    assert_materialized_query(sled.as_ref()).await?;

    let sled_dump = directory.path().join("sled.akdump");
    assert_eq!(dump(sled.as_ref(), "sled", &sled_dump).await?, summary);

    let sqlite_target = Arc::new(SqliteStorageEngine::open(directory.path().join("target.sqlite")).await?);
    assert_eq!(load(sqlite_target.clone(), &sled_dump).await?, summary);
    compare_entity(sled.as_ref(), sqlite_target.as_ref(), album_id).await?;
    assert_materialized_query(sqlite_target.as_ref()).await?;
    Ok(())
}

#[tokio::test]
async fn state_replay_failure_does_not_write_the_target() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let source = Arc::new(SqliteStorageEngine::open(directory.path().join("source.sqlite")).await?);
    populate(source.clone()).await?;
    let dump_file = directory.path().join("source.akdump");
    dump(source.as_ref(), "sqlite", &dump_file).await?;

    let inconsistent = directory.path().join("inconsistent.akdump");
    mutate_and_resign(&dump_file, &inconsistent, |records| {
        let system_lww = records
            .iter()
            .find(|record| record_text(record, "kind") == Some("state") && record_text(record, "collection") == Some("_ankurah_system"))
            .and_then(|record| record_value(record, "state_buffers"))
            .and_then(|buffers| record_value(buffers, "lww"))
            .expect("system state LWW buffer")
            .clone();
        let album = records
            .iter_mut()
            .find(|record| record_text(record, "kind") == Some("state") && record_text(record, "collection") == Some("album"))
            .expect("album state");
        let buffers = record_value_mut(album, "state_buffers").expect("album state buffers");
        insert_record_value(buffers, "lww", system_lww);
    })?;
    validate(&inconsistent)?;

    let target = Arc::new(SledStorageEngine::new_test()?);
    assert!(load(target.clone(), &inconsistent).await.is_err());
    let items = target.dump().await?;
    pin_mut!(items);
    assert!(items.next().await.is_none());

    let cli_target = directory.path().join("cli-target");
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_ak"))
        .arg("load")
        .arg("--all-durable-nodes-stopped")
        .arg("--file")
        .arg(&inconsistent)
        .arg("sled")
        .arg("--path")
        .arg(&cli_target)
        .output()?;
    assert!(!output.status.success());
    assert!(!cli_target.exists(), "semantic validation must finish before the embedded target is opened");
    Ok(())
}

#[tokio::test]
async fn binary_format_rejects_malformed_framing() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let source = Arc::new(SqliteStorageEngine::open(directory.path().join("source.sqlite")).await?);
    populate(source.clone()).await?;
    let dump_file = directory.path().join("source.akdump");
    dump(source.as_ref(), "sqlite", &dump_file).await?;
    let bytes = std::fs::read(&dump_file)?;

    let truncated = directory.path().join("truncated.akdump");
    std::fs::write(&truncated, &bytes[..bytes.len() - 1])?;
    assert!(validate(&truncated).expect_err("truncated frame must fail").to_string().contains("record length exceeds"));

    let trailing = directory.path().join("trailing.akdump");
    let mut trailing_bytes = bytes.clone();
    trailing_bytes.push(0);
    std::fs::write(&trailing, trailing_bytes)?;
    assert!(validate(&trailing).expect_err("trailing bytes must fail").to_string().contains("records follow the end record"));

    let unsupported = directory.path().join("unsupported.akdump");
    let mut unsupported_bytes = bytes;
    unsupported_bytes[8..12].copy_from_slice(&3_u32.to_be_bytes());
    std::fs::write(&unsupported, unsupported_bytes)?;
    assert!(validate(&unsupported).expect_err("unsupported version must fail").to_string().contains("unsupported dump format version 3"));

    let checksum = directory.path().join("checksum.akdump");
    let mut checksum_bytes = std::fs::read(&dump_file)?;
    let producer = checksum_bytes.windows(6).position(|window| window == b"0.10.0").expect("producer version in header");
    checksum_bytes[producer + 5] = b'1';
    std::fs::write(&checksum, checksum_bytes)?;
    assert!(matches!(validate(&checksum), Err(ankurah_cli::dump::DumpError::ChecksumMismatch { .. })));

    let unknown = directory.path().join("unknown-field.akdump");
    mutate_and_resign(&dump_file, &unknown, |records| {
        let event = records.iter_mut().find(|record| record_text(record, "kind") == Some("event")).expect("event record");
        insert_record_value(event, "future_field", ciborium::Value::Bool(true));
    })?;
    assert!(validate(&unknown).expect_err("unknown fields must fail").to_string().contains("unknown field"));
    Ok(())
}

async fn populate(storage: Arc<SqliteStorageEngine>) -> Result<EntityId> {
    let node = Node::new_durable(storage, PermissiveAgent::new());
    node.system.create().await?;
    let context = node.context(c)?;

    let transaction = context.begin();
    let album = transaction.create(&Album { name: "The rest of the owl".to_owned(), year: "2024".to_owned() }).await?;
    let album_id = album.id();
    transaction.commit().await?;

    let transaction = context.begin();
    transaction.get::<Album>(&album_id).await?.name().insert(0, "(o. ")?;
    transaction.commit().await?;
    Ok(album_id)
}

async fn compare_entity<A: StorageEngine, B: StorageEngine>(source: &A, target: &B, id: EntityId) -> Result<()> {
    let collection_id = CollectionId::from("album");
    let source = source.collection(&collection_id).await?;
    let target = target.collection(&collection_id).await?;
    assert_eq!(target.get_state(id).await?, source.get_state(id).await?);

    let mut source_events = source.dump_entity_events(id).await?.iter().map(serde_json::to_value).collect::<Result<Vec<_>, _>>()?;
    let mut target_events = target.dump_entity_events(id).await?.iter().map(serde_json::to_value).collect::<Result<Vec<_>, _>>()?;
    source_events.sort_by_key(serde_json::Value::to_string);
    target_events.sort_by_key(serde_json::Value::to_string);
    assert_eq!(target_events, source_events);
    Ok(())
}

async fn assert_materialized_query<E: StorageEngine>(engine: &E) -> Result<()> {
    let collection = engine.collection(&CollectionId::from("album")).await?;
    let selection = ankql_0_10::parser::parse_selection("name = '(o. The rest of the owl'")?;
    assert_eq!(collection.fetch_states(&selection).await?.len(), 1);
    Ok(())
}

fn assert_binary_record_encoding(path: &Path) -> Result<()> {
    let (_, records) = read_framed_records(path)?;
    let state = records
        .iter()
        .find(|record| {
            record_text(record, "kind") == Some("state")
                && record_value(record, "state_buffers").and_then(|buffers| record_value(buffers, "lww")).is_some()
        })
        .expect("state record with an LWW buffer");
    assert!(matches!(record_value(state, "entity_id"), Some(ciborium::Value::Bytes(_))));
    let buffers = record_value(state, "state_buffers").expect("state buffers");
    assert!(matches!(record_value(buffers, "lww"), Some(ciborium::Value::Bytes(_))));

    let event = records
        .iter()
        .find(|record| {
            record_text(record, "kind") == Some("event")
                && matches!(
                    record_value(record, "operations"),
                    Some(ciborium::Value::Array(operations))
                        if operations.iter().any(|operation| record_text(operation, "operation") == Some("backend"))
                )
        })
        .expect("event with backend operations");
    assert!(matches!(record_value(event, "id"), Some(ciborium::Value::Bytes(_))));
    let ciborium::Value::Array(operations) = record_value(event, "operations").expect("event operations") else {
        panic!("operations are not an array")
    };
    let backend = operations.iter().find(|operation| record_text(operation, "operation") == Some("backend")).expect("backend operation");
    let ciborium::Value::Array(diffs) = record_value(backend, "diffs").expect("backend diffs") else { panic!("diffs are not an array") };
    assert!(!diffs.is_empty());
    assert!(diffs.iter().all(|diff| matches!(diff, ciborium::Value::Bytes(_))));
    Ok(())
}

fn mutate_and_resign(source: impl AsRef<Path>, target: impl AsRef<Path>, mutate: impl FnOnce(&mut Vec<ciborium::Value>)) -> Result<()> {
    let (prefix, mut records) = read_framed_records(source.as_ref())?;
    let mut end = records.pop().expect("end record");
    assert_eq!(record_text(&end, "kind"), Some("end"));
    mutate(&mut records);

    let mut bytes = prefix.to_vec();
    let mut checksum = Sha256::new();
    checksum.update(prefix);
    for record in records {
        let payload = encode_record(&record)?;
        let length = (payload.len() as u64).to_be_bytes();
        checksum.update(length);
        checksum.update(&payload);
        bytes.extend(length);
        bytes.extend(payload);
    }
    *record_value_mut(&mut end, "sha256").expect("end checksum") =
        ciborium::Value::Text(checksum.finalize().iter().map(|byte| format!("{byte:02x}")).collect());
    let payload = encode_record(&end)?;
    bytes.extend((payload.len() as u64).to_be_bytes());
    bytes.extend(payload);
    std::fs::write(target, bytes)?;
    Ok(())
}

fn read_framed_records(path: &Path) -> Result<([u8; 12], Vec<ciborium::Value>)> {
    let contents = std::fs::read(path)?;
    let mut cursor = Cursor::new(contents.as_slice());
    let mut prefix = [0; 12];
    std::io::Read::read_exact(&mut cursor, &mut prefix)?;
    assert_eq!(&prefix[..8], b"AKDUMP\r\n");

    let mut records = Vec::new();
    while cursor.position() < contents.len() as u64 {
        let mut length = [0; 8];
        std::io::Read::read_exact(&mut cursor, &mut length)?;
        let length = usize::try_from(u64::from_be_bytes(length))?;
        let start = usize::try_from(cursor.position())?;
        let end = start.checked_add(length).expect("frame length overflow");
        let mut frame = Cursor::new(&contents[start..end]);
        records.push(ciborium::de::from_reader(&mut frame)?);
        assert_eq!(frame.position(), length as u64);
        cursor.set_position(end as u64);
    }
    Ok((prefix, records))
}

fn encode_record(record: &ciborium::Value) -> Result<Vec<u8>> {
    let mut payload = Vec::new();
    ciborium::ser::into_writer(record, &mut payload)?;
    Ok(payload)
}

fn record_text<'a>(record: &'a ciborium::Value, key: &str) -> Option<&'a str> {
    record_value(record, key).and_then(|value| match value {
        ciborium::Value::Text(value) => Some(value.as_str()),
        _ => None,
    })
}

fn record_value<'a>(record: &'a ciborium::Value, key: &str) -> Option<&'a ciborium::Value> {
    let ciborium::Value::Map(entries) = record else { return None };
    entries.iter().find_map(|(entry_key, value)| match entry_key {
        ciborium::Value::Text(entry_key) if entry_key == key => Some(value),
        _ => None,
    })
}

fn record_value_mut<'a>(record: &'a mut ciborium::Value, key: &str) -> Option<&'a mut ciborium::Value> {
    let ciborium::Value::Map(entries) = record else { return None };
    entries.iter_mut().find_map(|(entry_key, value)| match entry_key {
        ciborium::Value::Text(entry_key) if entry_key == key => Some(value),
        _ => None,
    })
}

fn insert_record_value(record: &mut ciborium::Value, key: &str, value: ciborium::Value) {
    let ciborium::Value::Map(entries) = record else { panic!("record is not a map") };
    assert!(
        !entries.iter().any(|(entry_key, _)| matches!(entry_key, ciborium::Value::Text(entry_key) if entry_key == key)),
        "duplicate test record key"
    );
    entries.push((ciborium::Value::Text(key.to_owned()), value));
}
