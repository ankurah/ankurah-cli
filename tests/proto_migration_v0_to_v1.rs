use std::{collections::BTreeSet, path::Path, sync::Arc};

extern crate ankurah_0_10 as ankurah;

use ankurah::{policy::DEFAULT_CONTEXT, Model, Node, PermissiveAgent};
use ankurah_cli::dump::{
    dump, load, load_prepared, prepare, prepare_load, validate, DumpError, DumpSummary, LoadOptions, DUMP_FORMAT_VERSION,
};
use ankurah_core_0_10::{
    property::backend::{backend_from_string, LWWBackend, PropertyBackend},
    storage::{StorageDump, StorageDumpItem, StorageEngine},
    value::Value,
};
use ankurah_proto_0_10::{Clock, CollectionId, EntityId, Membership, Operation};
use ankurah_storage_postgres_0_10::Postgres;
use ankurah_storage_sled_0_10::SledStorageEngine;
use ankurah_storage_sqlite_0_10::SqliteStorageEngine;
use anyhow::Result;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use futures_util::{pin_mut, StreamExt};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use testcontainers_modules::{postgres, testcontainers::runners::AsyncRunner};

const V0_FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/0.9.1-migrated-record.akdump");
const CONCURRENT_V0_FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/0.9.1-concurrent-lww.akdump");
const DOMAIN_ENTITY: &str = "AZ_aNh1YKnRhN0PwG4sZmQ";
const CONCURRENT_DOMAIN_ENTITY: &str = "AZ_aOyVPDl1hhHWI9G_XZw";
const OLD_SYSTEM_ENTITY: &str = "AZ_aNh1WIj1PXb0tJYQROQ";
const OLD_DOMAIN_EVENTS: &[&str] = &["YZsGG2HIhzNMl4eQ9Gu58c3CwoeBQKCHgpPb6tcSAB4", "yw78ZoJQebFvsJPX2Bp5QYedtM799t94-wqBbr94AbI"];

#[derive(Model, Debug, Serialize, Deserialize)]
pub struct MigratedRecord {
    body: String,
    #[active_type(LWW)]
    title: String,
}

#[tokio::test]
async fn migrates_a_real_0_9_1_dump_and_completes_model_registration() -> Result<()> {
    let expected = DumpSummary { events: 3, states: 2 };
    assert_eq!(validate(V0_FIXTURE)?, expected);
    assert_eq!(prepare(V0_FIXTURE)?.format_version(), 1);

    let target = Arc::new(SledStorageEngine::new_test()?);
    let loaded = load(target.clone(), V0_FIXTURE).await?;
    assert_ne!(loaded, expected, "protocol translation adds catalog and reconciliation records");
    assert_eq!(loaded, dump_summary(target.as_ref()).await?);

    let entity_id = EntityId::from_base64(DOMAIN_ENTITY)?;
    let collection = target.collection(&CollectionId::from("migratedrecord")).await?;
    let state = collection.get_state(entity_id).await?;
    let model = *state.payload.state.memberships.iter().next().expect("migrated model membership");
    assert_eq!(state.payload.state.memberships, BTreeSet::from([model]));

    let events = collection.dump_entity_events(entity_id).await?;
    assert_eq!(events.len(), 3);
    let old_ids = OLD_DOMAIN_EVENTS.iter().map(|id| ankurah_proto_0_10::EventId::from_base64(*id)).collect::<Result<BTreeSet<_>, _>>()?;
    assert!(events.iter().all(|event| !old_ids.contains(&event.payload.id())));

    let creation = events.iter().find(|event| event.payload.parent.is_empty()).expect("translated creation event");
    assert!(creation
        .payload
        .operations
        .iter()
        .any(|operation| { matches!(operation, Operation::Membership(Membership::Add(added)) if *added == model) }));
    assert_eq!(state.payload.state.head.len(), 1);
    let reconciliation_id = state.payload.state.head.iter().next().expect("single reconciliation head");
    let reconciliation = events.iter().find(|event| event.payload.id() == *reconciliation_id).expect("LWW reconciliation event");
    let descendant_id = reconciliation.payload.parent.iter().next().expect("translated legacy frontier");
    let descendant = events.iter().find(|event| event.payload.id() == *descendant_id).expect("translated descendant event");
    assert_eq!(descendant.payload.parent, Clock::from(creation.payload.id()));

    let system = target.collection(&CollectionId::fixed_name("_ankurah_system")).await?;
    let old_system_id = EntityId::from_base64(OLD_SYSTEM_ENTITY)?;
    assert!(matches!(system.get_state(old_system_id).await, Err(ankurah_core_0_10::error::RetrievalError::EntityNotFound(_))));

    let node = Node::new_durable(target.clone(), PermissiveAgent::new());
    node.system.wait_system_ready().await;
    let context = node.context(DEFAULT_CONTEXT)?;
    assert_eq!(context.register_model::<MigratedRecord>().await?, model);
    let record = context.get::<MigratedRecordView>(entity_id).await?;
    assert_eq!(record.body()?, "hello world");
    assert_eq!(record.title()?, "published");

    assert!(matches!(load(target, V0_FIXTURE).await, Err(DumpError::TargetNotEmpty)));
    Ok(())
}

#[tokio::test]
async fn preserves_concurrent_lww_winner_for_every_allocated_model_id() -> Result<()> {
    assert_eq!(validate(CONCURRENT_V0_FIXTURE)?, DumpSummary { events: 4, states: 2 });
    let entity_id = EntityId::from_base64(CONCURRENT_DOMAIN_ENTITY)?;

    for _ in 0..16 {
        let target = Arc::new(SledStorageEngine::new_test()?);
        load(target.clone(), CONCURRENT_V0_FIXTURE).await?;

        let collection = target.collection(&CollectionId::from("migratedrecord")).await?;
        let state = collection.get_state(entity_id).await?;
        let events = collection.dump_entity_events(entity_id).await?;
        assert_eq!(events.len(), 4, "three rewritten legacy events plus one reconciliation event");
        assert_eq!(state.payload.state.head.len(), 1);
        let reconciliation = events
            .iter()
            .find(|event| state.payload.state.head.contains(&event.payload.id()))
            .expect("reconciliation event at the new frontier");
        assert_eq!(reconciliation.payload.parent.len(), 2, "reconciliation descends both legacy branch tips");

        let node = Node::new_durable(target, PermissiveAgent::new());
        node.system.wait_system_ready().await;
        let context = node.context(DEFAULT_CONTEXT)?;
        let record = context.get::<MigratedRecordView>(entity_id).await?;
        assert_eq!(record.body()?, "hello world");
        assert_eq!(record.title()?, "left");
    }
    Ok(())
}

#[tokio::test]
async fn sqlite_materializes_migrated_values_for_typed_queries() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let target = Arc::new(SqliteStorageEngine::open(directory.path().join("target.sqlite")).await?);
    load(target.clone(), CONCURRENT_V0_FIXTURE).await?;

    let node = Node::new_durable(target, PermissiveAgent::new());
    node.system.wait_system_ready().await;
    let context = node.context(DEFAULT_CONTEXT)?;
    let records = context.fetch::<MigratedRecordView>("body = 'hello world' AND title = 'left'").await?;
    assert_eq!(records.len(), 1);
    Ok(())
}

#[tokio::test]
async fn postgres_loads_legacy_and_emits_current_format() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let container = postgres::Postgres::default().with_db_name("ankurah").with_user("postgres").with_password("postgres").start().await?;
    let host = container.get_host().await?;
    let port = container.get_host_port_ipv4(5432).await?;
    let url = format!("host={host} port={port} user=postgres password=postgres dbname=ankurah");
    let target = Arc::new(Postgres::open(&url).await?);
    load(target.clone(), CONCURRENT_V0_FIXTURE).await?;

    let node = Node::new_durable(target.clone(), PermissiveAgent::new());
    node.system.wait_system_ready().await;
    let context = node.context(DEFAULT_CONTEXT)?;
    let records = context.fetch::<MigratedRecordView>("body = 'hello world' AND title = 'left'").await?;
    assert_eq!(records.len(), 1);
    drop(context);
    drop(node);

    let current = directory.path().join("postgres-v2.akdump");
    dump(target.as_ref(), "postgres", &current).await?;
    assert_eq!(prepare(&current)?.format_version(), DUMP_FORMAT_VERSION);
    validate(&current)?;

    let restored_container =
        postgres::Postgres::default().with_db_name("ankurah").with_user("postgres").with_password("postgres").start().await?;
    let restored_host = restored_container.get_host().await?;
    let restored_port = restored_container.get_host_port_ipv4(5432).await?;
    let restored_url = format!("host={restored_host} port={restored_port} user=postgres password=postgres dbname=ankurah");
    let restored = Arc::new(Postgres::open(&restored_url).await?);
    load(restored.clone(), &current).await?;
    let restored_node = Node::new_durable(restored, PermissiveAgent::new());
    restored_node.system.wait_system_ready().await;
    let restored_context = restored_node.context(DEFAULT_CONTEXT)?;
    assert_eq!(restored_context.fetch::<MigratedRecordView>("body = 'hello world' AND title = 'left'").await?.len(), 1);
    Ok(())
}

#[tokio::test]
async fn refuses_legacy_attestations_unless_explicitly_dropped() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let attested = directory.path().join("attested.akdump");
    mutate_and_resign(V0_FIXTURE, &attested, |records| {
        let event =
            records.iter_mut().find(|record| record["kind"] == "event" && record["collection"] == "migratedrecord").expect("domain event");
        event["attestations"] = serde_json::json!(["c2lnbmVk"]);
        Ok(())
    })?;

    let target = Arc::new(SledStorageEngine::new_test()?);
    let error = match prepare_load(prepare(&attested)?, LoadOptions::default()).await {
        Err(error) => error,
        Ok(_) => panic!("attestations require consent"),
    };
    assert!(matches!(error, DumpError::LegacyAttestations));
    assert_dump_empty(target.as_ref()).await?;

    let options = LoadOptions { drop_legacy_attestations: true };
    let prepared = prepare_load(prepare(&attested)?, options).await?;
    load_prepared(target.clone(), prepared).await?;
    let items = target.dump().await?;
    pin_mut!(items);
    while let Some(item) = items.next().await {
        match item? {
            StorageDumpItem::Event(event) => assert!(event.attestations.is_empty()),
            StorageDumpItem::State(state) => assert!(state.attestations.is_empty()),
        }
    }
    Ok(())
}

#[tokio::test]
async fn replay_failure_does_not_touch_the_target() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let inconsistent = directory.path().join("inconsistent.akdump");
    mutate_and_resign(V0_FIXTURE, &inconsistent, |records| {
        let system_lww =
            records.iter().find(|record| record["kind"] == "state" && record["collection"] == "_ankurah_system").expect("system state")
                ["state_buffers"]["lww"]
                .clone();
        let state =
            records.iter_mut().find(|record| record["kind"] == "state" && record["collection"] == "migratedrecord").expect("domain state");
        state["state_buffers"]["lww"] = system_lww;
        Ok(())
    })?;
    validate(&inconsistent)?;

    let target = Arc::new(SledStorageEngine::new_test()?);
    assert!(load(target.clone(), &inconsistent).await.is_err());
    assert_dump_empty(target.as_ref()).await?;
    Ok(())
}

#[tokio::test]
async fn refuses_a_legacy_lww_state_that_disagrees_with_its_events() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let inconsistent = directory.path().join("inconsistent-lww.akdump");
    mutate_and_resign(V0_FIXTURE, &inconsistent, |records| {
        let state =
            records.iter_mut().find(|record| record["kind"] == "state" && record["collection"] == "migratedrecord").expect("domain state");
        let encoded = state["state_buffers"]["lww"].as_str().expect("encoded LWW state");
        let bytes = URL_SAFE_NO_PAD.decode(encoded)?;
        let backend = backend_from_string("lww", Some(&bytes))?;
        let backend = Arc::downcast::<LWWBackend>(backend.as_arc_dyn_any()).map_err(|_| anyhow::anyhow!("LWW downcast failed"))?;
        let property = "title".to_owned();
        let event_id = backend.get_event_id(&property).expect("title provenance");

        let change = LWWBackend::new();
        change.set(property, Some(Value::String("corrupt row".to_owned())));
        let operations = change.to_operations()?.expect("one LWW operation");
        backend.apply_operations_with_event(&operations, event_id)?;
        state["state_buffers"]["lww"] = serde_json::Value::String(URL_SAFE_NO_PAD.encode(backend.to_state_buffer()?));
        Ok(())
    })?;

    let target = Arc::new(SledStorageEngine::new_test()?);
    let error = load(target.clone(), &inconsistent).await.expect_err("legacy LWW mismatch must fail");
    assert!(error.to_string().contains("legacy LWW state does not match"));
    assert_dump_empty(target.as_ref()).await?;
    Ok(())
}

#[tokio::test]
async fn accepts_pre_0_9_lww_state_without_event_provenance() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let legacy = directory.path().join("legacy-lww.akdump");
    mutate_and_resign(V0_FIXTURE, &legacy, |records| {
        let state =
            records.iter_mut().find(|record| record["kind"] == "state" && record["collection"] == "migratedrecord").expect("domain state");
        let encoded = state["state_buffers"]["lww"].as_str().expect("encoded LWW state");
        let bytes = URL_SAFE_NO_PAD.decode(encoded)?;
        let backend = backend_from_string("lww", Some(&bytes))?;
        let backend = Arc::downcast::<LWWBackend>(backend.as_arc_dyn_any()).map_err(|_| anyhow::anyhow!("LWW downcast failed"))?;
        let unversioned = bincode::serialize(&backend.property_values())?;
        state["state_buffers"]["lww"] = serde_json::Value::String(URL_SAFE_NO_PAD.encode(unversioned));
        Ok(())
    })?;

    let target = Arc::new(SledStorageEngine::new_test()?);
    load(target.clone(), &legacy).await?;
    let node = Node::new_durable(target, PermissiveAgent::new());
    node.system.wait_system_ready().await;
    let context = node.context(DEFAULT_CONTEXT)?;
    let record = context.get::<MigratedRecordView>(EntityId::from_base64(DOMAIN_ENTITY)?).await?;
    assert_eq!(record.title()?, "published");
    Ok(())
}

#[test]
fn legacy_format_rejects_unknown_fields() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let unknown = directory.path().join("unknown-field.akdump");
    mutate_and_resign(V0_FIXTURE, &unknown, |records| {
        let state = records.iter_mut().find(|record| record["kind"] == "state").expect("state record");
        state["unknown"] = serde_json::Value::Bool(true);
        Ok(())
    })?;

    assert!(validate(&unknown).expect_err("unknown fields must fail").to_string().contains("unknown field"));
    Ok(())
}

async fn assert_dump_empty<E: StorageDump>(engine: &E) -> Result<()> {
    let items = engine.dump().await?;
    pin_mut!(items);
    assert!(items.next().await.is_none());
    Ok(())
}

async fn dump_summary<E: StorageDump>(engine: &E) -> Result<DumpSummary> {
    let items = engine.dump().await?;
    pin_mut!(items);
    let mut summary = DumpSummary { events: 0, states: 0 };
    while let Some(item) = items.next().await {
        match item? {
            StorageDumpItem::Event(_) => summary.events += 1,
            StorageDumpItem::State(_) => summary.states += 1,
        }
    }
    Ok(summary)
}

fn mutate_and_resign(
    source: impl AsRef<Path>,
    target: impl AsRef<Path>,
    mutate: impl FnOnce(&mut Vec<serde_json::Value>) -> Result<()>,
) -> Result<()> {
    let contents = std::fs::read_to_string(source)?;
    let mut records = contents.lines().map(serde_json::from_str).collect::<Result<Vec<serde_json::Value>, _>>()?;
    let mut end = records.pop().expect("end record");
    assert_eq!(end["kind"], "end");
    mutate(&mut records)?;

    let mut bytes = Vec::new();
    let mut checksum = Sha256::new();
    for record in records {
        let mut line = serde_json::to_vec(&record)?;
        line.push(b'\n');
        checksum.update(&line);
        bytes.extend(line);
    }
    end["sha256"] = serde_json::Value::String(checksum.finalize().iter().map(|byte| format!("{byte:02x}")).collect());
    serde_json::to_writer(&mut bytes, &end)?;
    bytes.push(b'\n');
    std::fs::write(target, bytes)?;
    Ok(())
}
