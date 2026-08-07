//! Versioned logical dumps shared by the native storage engines.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fs::File,
    io::{BufRead, BufReader, BufWriter, Read, Write},
    path::{Path, PathBuf},
    sync::{Mutex, RwLock},
    time::{SystemTime, UNIX_EPOCH},
};

use ankurah_core_0_10::{
    entity::Entity,
    error::RetrievalError,
    property::backend::backend_from_string,
    retrieval::GetEvents,
    schema,
    storage::{StorageCollection, StorageDump, StorageDumpItem},
    value::{Value, ValueType},
};
use ankurah_proto_0_10::{
    Attestation, AttestationSet, Attested, BackendOperation, Clock, CollectionId, EntityId, EntityState, Event, EventId, Membership,
    ModelId, Operation, OperationSet, State, StateBuffers, SystemModel, PROTOCOL_VERSION,
};
use async_trait::async_trait;
use futures_util::{pin_mut, StreamExt};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;

pub(crate) mod v1;

pub const DUMP_FORMAT: &str = "ankurah-portable-dump";
pub const DUMP_FORMAT_VERSION: u32 = 2;
const DUMP_MAGIC: &[u8; 8] = b"AKDUMP\r\n";
const DUMP_PREFIX_LEN: u64 = DUMP_MAGIC.len() as u64 + 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DumpSummary {
    pub states: u64,
    pub events: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum DumpError {
    #[error("dump I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("dump JSON is invalid: {0}")]
    Json(#[from] serde_json::Error),
    #[error("dump CBOR is invalid: {0}")]
    Cbor(String),
    #[error("storage operation failed: {0}")]
    Storage(String),
    #[error("dump record {line} is invalid: {message}")]
    InvalidRecord { line: u64, message: String },
    #[error("dump is incomplete: no end record")]
    MissingEnd,
    #[error("dump checksum mismatch: expected {expected}, calculated {actual}")]
    ChecksumMismatch { expected: String, actual: String },
    #[error("target already contains Ankurah data; load only accepts an empty target")]
    TargetNotEmpty,
    #[error("dump output already exists: {0}")]
    OutputExists(PathBuf),
    #[error("legacy dump contains attestations that cannot survive protocol translation; pass --drop-attestations to discard them")]
    LegacyAttestations,
    #[error("legacy collection {0:?} cannot be translated into the 0.10 catalog")]
    LegacyCollection(String),
}

#[derive(Debug, Clone, Copy, Default)]
pub struct LoadOptions {
    pub drop_legacy_attestations: bool,
}

pub struct PreparedArchive {
    inner: PreparedArchiveInner,
}

enum PreparedArchiveInner {
    V2(PreparedDump),
    V1(v1::PreparedV1),
}

pub struct PreparedLoad {
    inner: PreparedLoadInner,
}

enum PreparedLoadInner {
    V2(PreparedDump),
    V1(crate::proto_migrations::v0_to_v1::PreparedMigration),
}

impl PreparedArchive {
    pub fn summary(&self) -> DumpSummary {
        match &self.inner {
            PreparedArchiveInner::V2(prepared) => prepared.summary,
            PreparedArchiveInner::V1(prepared) => prepared.summary(),
        }
    }

    pub fn format_version(&self) -> u32 {
        match self.inner {
            PreparedArchiveInner::V2(_) => DUMP_FORMAT_VERSION,
            PreparedArchiveInner::V1(_) => v1::DUMP_FORMAT_VERSION,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum DumpRecord {
    Header {
        format: String,
        format_version: u32,
        protocol_version: u32,
        producer_version: String,
        created_at_unix_seconds: u64,
        source_engine: String,
    },
    Event {
        id: DumpBytes,
        collection: String,
        entity_id: DumpBytes,
        operations: Vec<DumpOperation>,
        parent: Vec<DumpBytes>,
        attestations: Vec<DumpBytes>,
    },
    State {
        collection: String,
        entity_id: DumpBytes,
        state_buffers: BTreeMap<String, DumpBytes>,
        memberships: Vec<DumpModelId>,
        head: Vec<DumpBytes>,
        attestations: Vec<DumpBytes>,
    },
    End {
        states: u64,
        events: u64,
        sha256: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum DumpOperation {
    Backend { backend: String, diffs: Vec<DumpBytes> },
    MembershipAdd { model: DumpModelId },
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
struct DumpBytes(#[serde(with = "serde_bytes")] Vec<u8>);

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum DumpModelId {
    Entity { id: DumpBytes },
    System { model: DumpSystemModel },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum DumpSystemModel {
    System,
    Model,
    Property,
    ModelProperty,
}

impl From<ModelId> for DumpModelId {
    fn from(value: ModelId) -> Self {
        match value {
            ModelId::EntityId(id) => Self::Entity { id: encode_entity_id(id) },
            ModelId::System(model) => Self::System { model: model.into() },
        }
    }
}

impl DumpModelId {
    fn into_model(self, line: u64) -> Result<ModelId, DumpError> {
        match self {
            Self::Entity { id } => Ok(ModelId::EntityId(decode_entity_id(id, line)?)),
            Self::System { model } => Ok(ModelId::System(model.into())),
        }
    }
}

impl From<SystemModel> for DumpSystemModel {
    fn from(value: SystemModel) -> Self {
        match value {
            SystemModel::System => Self::System,
            SystemModel::Model => Self::Model,
            SystemModel::Property => Self::Property,
            SystemModel::ModelProperty => Self::ModelProperty,
        }
    }
}

impl From<DumpSystemModel> for SystemModel {
    fn from(value: DumpSystemModel) -> Self {
        match value {
            DumpSystemModel::System => Self::System,
            DumpSystemModel::Model => Self::Model,
            DumpSystemModel::Property => Self::Property,
            DumpSystemModel::ModelProperty => Self::ModelProperty,
        }
    }
}

pub async fn dump<E: StorageDump>(engine: &E, source_engine: &str, destination: impl AsRef<Path>) -> Result<DumpSummary, DumpError> {
    validate_source_engine(source_engine, 0)?;
    let destination = destination.as_ref();
    if destination.exists() {
        return Err(DumpError::OutputExists(destination.to_path_buf()));
    }

    let parent = destination.parent().filter(|path| !path.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let mut temporary = NamedTempFile::new_in(parent)?;
    let summary = {
        let mut writer = BufWriter::new(temporary.as_file_mut());
        let summary = dump_to_writer(engine, source_engine, &mut writer).await?;
        writer.flush()?;
        summary
    };
    temporary.as_file().sync_all()?;
    let (validated, _, _) = inspect_dump(temporary.reopen()?)?;
    if validated != summary {
        return Err(invalid(0, format!("generated dump summary changed during validation: wrote {summary:?}, read {validated:?}")));
    }
    let _persisted = temporary.persist_noclobber(destination).map_err(|error| {
        if error.error.kind() == std::io::ErrorKind::AlreadyExists {
            DumpError::OutputExists(destination.to_path_buf())
        } else {
            DumpError::Io(error.error)
        }
    })?;
    #[cfg(unix)]
    File::open(parent)?.sync_all()?;
    Ok(summary)
}

async fn load_current<E: StorageDump>(engine: &E, prepared: PreparedDump) -> Result<DumpSummary, DumpError> {
    let target = engine.dump().await.map_err(storage_error)?;
    pin_mut!(target);
    if let Some(item) = target.next().await {
        item.map_err(storage_error)?;
        return Err(DumpError::TargetNotEmpty);
    }

    let mut collections = HashMap::<CollectionId, std::sync::Arc<dyn StorageCollection>>::new();
    for id in &prepared.collections {
        let collection = engine.collection(id).await.map_err(|error| DumpError::Storage(error.to_string()))?;
        collections.insert(id.clone(), collection);
    }

    let mut reader = prepared.reader()?;
    while let Some(record) = reader.next_record()? {
        let line = reader.line_number;
        if !matches!(&record, DumpRecord::Event { .. }) {
            continue;
        }
        let event = record.into_event(line)?;
        let collection_id = event.payload.collection.clone();
        let collection = collections
            .get(&collection_id)
            .ok_or_else(|| invalid(line, format!("validated dump did not prepare event collection {collection_id}")))?
            .clone();
        if !collection.add_event(&event).await.map_err(|error| DumpError::Storage(error.to_string()))? {
            return Err(DumpError::Storage(format!(
                "event {} already exists after the target was confirmed empty; recreate the target and retry",
                event.payload.id()
            )));
        }
    }

    let mut reader = prepared.reader()?;
    while let Some(record) = reader.next_record()? {
        let line = reader.line_number;
        if !matches!(&record, DumpRecord::State { .. }) {
            continue;
        }
        let state = record.into_state(line)?;
        let collection_id = state.payload.collection.clone();
        let collection = collections
            .get(&collection_id)
            .ok_or_else(|| invalid(line, format!("validated dump did not prepare state collection {collection_id}")))?
            .clone();
        if !collection.set_state(state).await.map_err(|error| DumpError::Storage(error.to_string()))? {
            return Err(DumpError::Storage(
                "state was rejected after the target was confirmed empty; recreate the target and retry".to_owned(),
            ));
        }
    }

    Ok(prepared.summary)
}

async fn validate_current_replay(prepared: &PreparedDump) -> Result<(), DumpError> {
    for plan in &prepared.entities {
        let entity = Entity::create(plan.entity_id, plan.collection.clone());
        let getter = ReplayEvents::default();
        for (expected_id, offset) in &plan.events {
            let event = prepared.read_event(*offset)?;
            if &event.payload.id() != expected_id
                || event.payload.collection != plan.collection
                || event.payload.entity_id != plan.entity_id
            {
                return Err(invalid(0, "validated event changed while preparing replay"));
            }
            getter.insert(event.payload.clone());
            if !entity.apply_event(&getter, &event.payload).await.map_err(|error| invalid(0, error.to_string()))? {
                return Err(invalid(0, format!("event {expected_id} did not advance replay state")));
            }
        }

        let stored = prepared.read_state(plan.state_offset)?;
        if stored.payload.collection != plan.collection || stored.payload.entity_id != plan.entity_id {
            return Err(invalid(0, "validated state changed while preparing replay"));
        }
        let rebuilt = entity.to_state().map_err(|error| invalid(0, error.to_string()))?;
        if rebuilt != stored.payload.state {
            return Err(invalid(0, format!("state {}/{} does not match replayed event history", plan.collection, plan.entity_id)));
        }
    }
    Ok(())
}

#[derive(Default)]
struct ReplayEvents(RwLock<HashMap<EventId, Event>>);

impl ReplayEvents {
    fn insert(&self, event: Event) { self.0.write().unwrap().insert(event.id(), event); }
}

#[async_trait]
impl GetEvents for ReplayEvents {
    async fn get_event(&self, event_id: &EventId) -> Result<Event, RetrievalError> {
        self.0.read().unwrap().get(event_id).cloned().ok_or_else(|| RetrievalError::EventNotFound(event_id.clone()))
    }

    async fn event_stored(&self, event_id: &EventId) -> Result<bool, RetrievalError> { Ok(self.0.read().unwrap().contains_key(event_id)) }
}

pub fn prepare(source: impl AsRef<Path>) -> Result<PreparedArchive, DumpError> {
    let source = source.as_ref();
    let version = probe_format_version(source)?;
    let inner = match version {
        DUMP_FORMAT_VERSION => PreparedArchiveInner::V2(PreparedDump::open(source)?),
        v1::DUMP_FORMAT_VERSION => PreparedArchiveInner::V1(v1::PreparedV1::open(source)?),
        _ => return Err(invalid(1, format!("unsupported dump format version {version}"))),
    };
    Ok(PreparedArchive { inner })
}

pub fn validate(source: impl AsRef<Path>) -> Result<DumpSummary, DumpError> { Ok(prepare(source)?.summary()) }

pub async fn load<E>(engine: std::sync::Arc<E>, source: impl AsRef<Path>) -> Result<DumpSummary, DumpError>
where E: StorageDump + 'static {
    let prepared = prepare_load(prepare(source)?, LoadOptions::default()).await?;
    load_prepared(engine, prepared).await
}

/// Complete replay or protocol translation without opening the destination.
/// The returned source is ready for the comparatively small write-only phase.
pub async fn prepare_load(prepared: PreparedArchive, options: LoadOptions) -> Result<PreparedLoad, DumpError> {
    let inner = match prepared.inner {
        PreparedArchiveInner::V2(prepared) => {
            validate_current_replay(&prepared).await?;
            PreparedLoadInner::V2(prepared)
        }
        PreparedArchiveInner::V1(prepared) => PreparedLoadInner::V1(crate::proto_migrations::v0_to_v1::prepare(prepared, options).await?),
    };
    Ok(PreparedLoad { inner })
}

pub async fn load_prepared<E>(engine: std::sync::Arc<E>, prepared: PreparedLoad) -> Result<DumpSummary, DumpError>
where E: StorageDump + 'static {
    match prepared.inner {
        PreparedLoadInner::V2(prepared) => load_current(engine.as_ref(), prepared).await,
        PreparedLoadInner::V1(prepared) => crate::proto_migrations::v0_to_v1::load(engine, prepared).await,
    }
}

#[derive(Deserialize)]
struct HeaderProbe {
    kind: String,
    format: String,
    format_version: u32,
}

fn probe_format_version(source: &Path) -> Result<u32, DumpError> {
    let file = File::open(source)?;
    let mut reader = BufReader::new(file);
    let mut magic = [0; DUMP_MAGIC.len()];
    let has_full_prefix = match reader.read_exact(&mut magic) {
        Ok(()) => true,
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => false,
        Err(error) => return Err(DumpError::Io(error)),
    };
    if has_full_prefix && &magic == DUMP_MAGIC {
        let mut version = [0; 4];
        reader.read_exact(&mut version).map_err(|error| {
            if error.kind() == std::io::ErrorKind::UnexpectedEof {
                invalid(0, "truncated dump format prefix")
            } else {
                DumpError::Io(error)
            }
        })?;
        return Ok(u32::from_be_bytes(version));
    }

    let file = File::open(source)?;
    let mut reader = BufReader::new(file);
    let mut line = Vec::new();
    if reader.read_until(b'\n', &mut line)? == 0 {
        return Err(DumpError::MissingEnd);
    }
    let header: HeaderProbe = serde_json::from_slice(&line).map_err(|error| invalid(1, error.to_string()))?;
    if header.kind != "header" {
        return Err(invalid(1, "the first record must be a header"));
    }
    if header.format != DUMP_FORMAT {
        return Err(invalid(1, format!("unsupported dump format {:?}", header.format)));
    }
    Ok(header.format_version)
}

async fn dump_to_writer<E: StorageDump, W: Write>(engine: &E, source_engine: &str, writer: &mut W) -> Result<DumpSummary, DumpError> {
    let created_at_unix_seconds = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|error| invalid(0, error.to_string()))?.as_secs();
    let mut checksum = Sha256::new();
    write_prefix(writer, &mut checksum)?;
    write_hashed_record(
        writer,
        &mut checksum,
        &DumpRecord::Header {
            format: DUMP_FORMAT.to_owned(),
            format_version: DUMP_FORMAT_VERSION,
            protocol_version: PROTOCOL_VERSION,
            producer_version: env!("CARGO_PKG_VERSION").to_owned(),
            created_at_unix_seconds,
            source_engine: source_engine.to_owned(),
        },
    )?;

    let mut summary = DumpSummary { states: 0, events: 0 };
    let items = engine.dump().await.map_err(storage_error)?;
    pin_mut!(items);
    let mut saw_state = false;
    while let Some(item) = items.next().await {
        match item.map_err(storage_error)? {
            StorageDumpItem::Event(event) => {
                if saw_state {
                    return Err(invalid(0, "storage emitted an event after its first state"));
                }
                write_hashed_record(writer, &mut checksum, &DumpRecord::from_event(event)?)?;
                summary.events += 1;
            }
            StorageDumpItem::State(state) => {
                saw_state = true;
                write_hashed_record(writer, &mut checksum, &DumpRecord::from_state(state)?)?;
                summary.states += 1;
            }
        }
    }

    let sha256 = digest_hex(checksum.finalize().as_slice());
    write_record(writer, &DumpRecord::End { states: summary.states, events: summary.events, sha256 })?;
    Ok(summary)
}

impl DumpRecord {
    fn from_event(event: Attested<Event>) -> Result<Self, DumpError> {
        let id = encode_event_id(&event.payload.id());
        let mut operations = Vec::with_capacity(event.payload.operations.0.len());
        for operation in event.payload.operations.0 {
            match operation {
                Operation::Backend { backend, operations: diffs } => {
                    backend_from_string(&backend, None).map_err(|error| invalid(0, error.to_string()))?;
                    operations.push(DumpOperation::Backend {
                        backend,
                        diffs: diffs.into_iter().map(|operation| DumpBytes(operation.diff)).collect(),
                    });
                }
                Operation::Membership(Membership::Add(model)) => {
                    operations.push(DumpOperation::MembershipAdd { model: model.into() });
                }
            }
        }
        Ok(Self::Event {
            id,
            collection: event.payload.collection.to_string(),
            entity_id: encode_entity_id(event.payload.entity_id),
            operations,
            parent: encode_clock(&event.payload.parent),
            attestations: encode_attestations(event.attestations),
        })
    }

    fn from_state(state: Attested<EntityState>) -> Result<Self, DumpError> {
        let mut state_buffers = BTreeMap::new();
        for (backend, buffer) in state.payload.state.state_buffers.0 {
            backend_from_string(&backend, Some(&buffer)).map_err(|error| invalid(0, error.to_string()))?;
            state_buffers.insert(backend, DumpBytes(buffer));
        }
        Ok(Self::State {
            collection: state.payload.collection.to_string(),
            entity_id: encode_entity_id(state.payload.entity_id),
            state_buffers,
            memberships: state.payload.state.memberships.into_iter().map(Into::into).collect(),
            head: encode_clock(&state.payload.state.head),
            attestations: encode_attestations(state.attestations),
        })
    }

    fn into_event(self, line: u64) -> Result<Attested<Event>, DumpError> {
        let Self::Event { id, collection, entity_id, operations, parent, attestations } = self else {
            return Err(invalid(line, "record is not an event"));
        };
        let declared_id = decode_event_id(id, line)?;
        let mut decoded_operations = Vec::with_capacity(operations.len());
        for operation in operations {
            match operation {
                DumpOperation::Backend { backend, diffs } => {
                    let property_backend = backend_from_string(&backend, None).map_err(|error| invalid(line, error.to_string()))?;
                    let diffs = diffs.into_iter().map(|diff| BackendOperation { diff: diff.0 }).collect::<Vec<_>>();
                    property_backend.apply_operations(&diffs).map_err(|error| invalid(line, error.to_string()))?;
                    decoded_operations.push(Operation::Backend { backend, operations: diffs });
                }
                DumpOperation::MembershipAdd { model } => {
                    decoded_operations.push(Operation::Membership(Membership::Add(model.into_model(line)?)));
                }
            }
        }
        let event = Attested {
            payload: Event {
                collection: CollectionId::from(collection),
                entity_id: decode_entity_id(entity_id, line)?,
                operations: OperationSet(decoded_operations),
                parent: decode_clock(parent, line)?,
            },
            attestations: decode_attestations(attestations),
        };
        if event.payload.id() != declared_id {
            return Err(invalid(line, format!("event id {declared_id} does not match its payload")));
        }
        Ok(event)
    }

    fn into_state(self, line: u64) -> Result<Attested<EntityState>, DumpError> {
        let Self::State { collection, entity_id, state_buffers, memberships, head, attestations } = self else {
            return Err(invalid(line, "record is not a state"));
        };
        let mut decoded_buffers = BTreeMap::new();
        for (backend, DumpBytes(buffer)) in state_buffers {
            backend_from_string(&backend, Some(&buffer)).map_err(|error| invalid(line, error.to_string()))?;
            decoded_buffers.insert(backend, buffer);
        }
        let decoded_memberships = memberships.iter().cloned().map(|model| model.into_model(line)).collect::<Result<BTreeSet<_>, _>>()?;
        let canonical = decoded_memberships.iter().copied().map(DumpModelId::from).collect::<Vec<_>>();
        if canonical != memberships {
            return Err(invalid(line, "state memberships must be sorted and deduplicated"));
        }
        Ok(Attested {
            payload: EntityState {
                collection: CollectionId::from(collection),
                entity_id: decode_entity_id(entity_id, line)?,
                state: State {
                    state_buffers: StateBuffers(decoded_buffers),
                    memberships: decoded_memberships,
                    head: decode_clock(head, line)?,
                },
            },
            attestations: decode_attestations(attestations),
        })
    }
}

fn encode_attestations(attestations: AttestationSet) -> Vec<DumpBytes> {
    attestations.0.into_iter().map(|attestation| DumpBytes(attestation.0)).collect()
}

fn decode_attestations(attestations: Vec<DumpBytes>) -> AttestationSet {
    AttestationSet(attestations.into_iter().map(|attestation| Attestation(attestation.0)).collect())
}

fn encode_entity_id(id: EntityId) -> DumpBytes { DumpBytes(id.to_bytes().to_vec()) }

fn decode_entity_id(bytes: DumpBytes, line: u64) -> Result<EntityId, DumpError> {
    EntityId::try_from(bytes.0).map_err(|error| invalid(line, error.to_string()))
}

fn encode_event_id(id: &EventId) -> DumpBytes { DumpBytes(id.as_bytes().to_vec()) }

fn decode_event_id(bytes: DumpBytes, line: u64) -> Result<EventId, DumpError> {
    EventId::try_from(bytes.0).map_err(|error| invalid(line, error.to_string()))
}

fn encode_clock(clock: &Clock) -> Vec<DumpBytes> { clock.iter().map(encode_event_id).collect() }

fn decode_clock(encoded: Vec<DumpBytes>, line: u64) -> Result<Clock, DumpError> {
    let ids = encoded.iter().cloned().map(|id| decode_event_id(id, line)).collect::<Result<Vec<_>, _>>()?;
    let clock = Clock::new(ids);
    if encode_clock(&clock) != encoded {
        return Err(invalid(line, "clock entries must be sorted and deduplicated"));
    }
    Ok(clock)
}

fn write_prefix<W: Write>(writer: &mut W, checksum: &mut Sha256) -> Result<(), DumpError> {
    let version = DUMP_FORMAT_VERSION.to_be_bytes();
    writer.write_all(DUMP_MAGIC)?;
    writer.write_all(&version)?;
    checksum.update(DUMP_MAGIC);
    checksum.update(version);
    Ok(())
}

fn write_hashed_record<W: Write>(writer: &mut W, checksum: &mut Sha256, record: &DumpRecord) -> Result<(), DumpError> {
    let length = encoded_record_length(record)?.to_be_bytes();
    checksum.update(length);
    writer.write_all(&length)?;
    write_cbor(record, HashingWriter { writer, checksum })
}

fn write_record<W: Write>(writer: &mut W, record: &DumpRecord) -> Result<(), DumpError> {
    writer.write_all(&encoded_record_length(record)?.to_be_bytes())?;
    write_cbor(record, writer)
}

fn encoded_record_length(record: &DumpRecord) -> Result<u64, DumpError> {
    let mut writer = CountingWriter::default();
    write_cbor(record, &mut writer)?;
    Ok(writer.bytes)
}

fn write_cbor<W: Write>(record: &DumpRecord, writer: W) -> Result<(), DumpError> {
    ciborium::ser::into_writer(record, writer).map_err(|error| match error {
        ciborium::ser::Error::Io(error) => DumpError::Io(error),
        ciborium::ser::Error::Value(message) => DumpError::Cbor(message),
    })
}

#[derive(Default)]
struct CountingWriter {
    bytes: u64,
}

impl Write for CountingWriter {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.bytes = self
            .bytes
            .checked_add(buffer.len() as u64)
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "CBOR record length overflow"))?;
        Ok(buffer.len())
    }

    fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
}

struct HashingWriter<'a, W> {
    writer: &'a mut W,
    checksum: &'a mut Sha256,
}

impl<W: Write> Write for HashingWriter<'_, W> {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        let written = self.writer.write(buffer)?;
        self.checksum.update(&buffer[..written]);
        Ok(written)
    }

    fn write_all(&mut self, buffer: &[u8]) -> std::io::Result<()> {
        self.writer.write_all(buffer)?;
        self.checksum.update(buffer);
        Ok(())
    }

    fn flush(&mut self) -> std::io::Result<()> { self.writer.flush() }
}

fn digest_hex(bytes: &[u8]) -> String { bytes.iter().map(|byte| format!("{byte:02x}")).collect() }

struct PreparedDump {
    record_reader: Mutex<File>,
    file_length: u64,
    spool: NamedTempFile,
    summary: DumpSummary,
    collections: Vec<CollectionId>,
    entities: Vec<CurrentEntityPlan>,
}

impl PreparedDump {
    fn open(source: &Path) -> Result<Self, DumpError> {
        let mut source = File::open(source)?;
        let mut spool = NamedTempFile::new()?;
        std::io::copy(&mut source, &mut spool)?;
        spool.as_file_mut().flush()?;
        let (summary, collections, entities) = inspect_dump(spool.reopen()?)?;
        let file_length = spool.as_file().metadata()?.len();
        let record_reader = Mutex::new(spool.reopen()?);
        Ok(Self { record_reader, file_length, spool, summary, collections, entities })
    }

    fn reader(&self) -> Result<DumpReader, DumpError> { DumpReader::new(self.spool.reopen()?) }

    fn read_event(&self, offset: u64) -> Result<Attested<Event>, DumpError> {
        match self.read_record(offset)? {
            record @ DumpRecord::Event { .. } => record.into_event(0),
            _ => Err(invalid(0, "event offset does not point to an event")),
        }
    }

    fn read_state(&self, offset: u64) -> Result<Attested<EntityState>, DumpError> {
        match self.read_record(offset)? {
            record @ DumpRecord::State { .. } => record.into_state(0),
            _ => Err(invalid(0, "state offset does not point to a state")),
        }
    }

    fn read_record(&self, offset: u64) -> Result<DumpRecord, DumpError> {
        use std::io::{Seek, SeekFrom};

        if offset >= self.file_length {
            return Err(invalid(0, "record offset points beyond the validated dump"));
        }
        let mut file = self.record_reader.lock().map_err(|_| invalid(0, "dump spool reader lock is poisoned"))?;
        file.seek(SeekFrom::Start(offset))?;
        let (record, _) = read_record_frame(&mut *file, 0, self.file_length - offset, None)?;
        Ok(record)
    }
}

struct CurrentEntityPlan {
    collection: CollectionId,
    entity_id: EntityId,
    events: Vec<(EventId, u64)>,
    state_offset: u64,
}

fn inspect_dump(file: File) -> Result<(DumpSummary, Vec<CollectionId>, Vec<CurrentEntityPlan>), DumpError> {
    let mut reader = DumpReader::new(file)?;
    while reader.next_record()?.is_some() {}
    let summary = reader.summary.expect("reader only ends after a validated end record");
    let collections = reader.validator.collections.iter().cloned().collect();
    let entities = reader.validator.entity_plans(reader.line_number)?;
    Ok((summary, collections, entities))
}

struct DumpReader {
    reader: BufReader<File>,
    file_length: u64,
    checksum: Sha256,
    validator: DumpValidator,
    line_number: u64,
    byte_offset: u64,
    summary: Option<DumpSummary>,
}

impl DumpReader {
    fn new(file: File) -> Result<Self, DumpError> {
        let file_length = file.metadata()?.len();
        let mut reader = BufReader::new(file);
        let prefix = read_v2_prefix(&mut reader)?;
        let mut checksum = Sha256::new();
        checksum.update(prefix);
        Ok(Self {
            reader,
            file_length,
            checksum,
            validator: DumpValidator::default(),
            line_number: 0,
            byte_offset: DUMP_PREFIX_LEN,
            summary: None,
        })
    }

    fn next_record(&mut self) -> Result<Option<DumpRecord>, DumpError> {
        if self.summary.is_some() {
            return Ok(None);
        }
        if self.byte_offset == self.file_length {
            return Err(DumpError::MissingEnd);
        }
        let record_offset = self.byte_offset;
        self.line_number += 1;
        let mut candidate_checksum = self.checksum.clone();
        let (record, frame_length) =
            read_record_frame(&mut self.reader, self.line_number, self.file_length - self.byte_offset, Some(&mut candidate_checksum))?;
        self.byte_offset += frame_length;
        if let DumpRecord::End { states, events, sha256 } = &record {
            let actual = digest_hex(self.checksum.clone().finalize().as_slice());
            if *sha256 != actual {
                return Err(DumpError::ChecksumMismatch { expected: sha256.clone(), actual });
            }
            let summary = DumpSummary { states: *states, events: *events };
            self.validator.finish(summary, self.line_number)?;
            if self.byte_offset != self.file_length {
                return Err(invalid(self.line_number + 1, "records follow the end record"));
            }
            self.summary = Some(summary);
            return Ok(None);
        }
        self.checksum = candidate_checksum;
        self.validator.accept(&record, self.line_number, record_offset)?;
        Ok(Some(record))
    }
}

fn read_v2_prefix<R: Read>(reader: &mut R) -> Result<[u8; DUMP_PREFIX_LEN as usize], DumpError> {
    let mut prefix = [0; DUMP_PREFIX_LEN as usize];
    reader.read_exact(&mut prefix).map_err(|error| {
        if error.kind() == std::io::ErrorKind::UnexpectedEof {
            invalid(0, "truncated dump format prefix")
        } else {
            DumpError::Io(error)
        }
    })?;
    if &prefix[..DUMP_MAGIC.len()] != DUMP_MAGIC {
        return Err(invalid(0, "invalid dump format magic"));
    }
    let version = u32::from_be_bytes(prefix[DUMP_MAGIC.len()..].try_into().expect("version prefix has four bytes"));
    if version != DUMP_FORMAT_VERSION {
        return Err(invalid(0, format!("unsupported dump format version {version}")));
    }
    Ok(prefix)
}

fn read_record_frame<R: Read>(
    reader: &mut R,
    line: u64,
    available: u64,
    mut checksum: Option<&mut Sha256>,
) -> Result<(DumpRecord, u64), DumpError> {
    if available < 8 {
        return Err(invalid(line, "truncated record length"));
    }
    let mut length = [0; 8];
    reader.read_exact(&mut length)?;
    let payload_length = u64::from_be_bytes(length);
    if payload_length > available - length.len() as u64 {
        return Err(invalid(line, "record length exceeds the remaining dump bytes"));
    }
    if let Some(checksum) = checksum.as_deref_mut() {
        checksum.update(length);
    }
    let mut frame = FrameReader { reader, remaining: payload_length, checksum };
    let record = ciborium::de::from_reader(&mut frame).map_err(|error| invalid(line, error.to_string()))?;
    if frame.remaining != 0 {
        return Err(invalid(line, "record frame contains trailing bytes"));
    }
    Ok((record, length.len() as u64 + payload_length))
}

struct FrameReader<'a, R> {
    reader: &'a mut R,
    remaining: u64,
    checksum: Option<&'a mut Sha256>,
}

impl<R: Read> Read for FrameReader<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if buffer.is_empty() || self.remaining == 0 {
            return Ok(0);
        }
        let limit = usize::try_from(self.remaining.min(buffer.len() as u64)).expect("read limit fits usize");
        let read = self.reader.read(&mut buffer[..limit])?;
        if read == 0 {
            return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "truncated CBOR record"));
        }
        self.remaining -= read as u64;
        if let Some(checksum) = &mut self.checksum {
            checksum.update(&buffer[..read]);
        }
        Ok(read)
    }
}

type EntityKey = (CollectionId, EntityId);

#[derive(Default)]
struct DumpValidator {
    saw_header: bool,
    collections: BTreeSet<CollectionId>,
    states: HashMap<EntityKey, ValidatedState>,
    events: HashMap<EventId, EntityKey>,
    event_parents: HashMap<EventId, BTreeSet<EventId>>,
    event_offsets: HashMap<EventId, u64>,
    entity_events: HashMap<EntityKey, BTreeSet<EventId>>,
    entity_parents: HashMap<EntityKey, BTreeSet<EventId>>,
    entity_collections: HashMap<EntityId, CollectionId>,
    creation_memberships: HashMap<EntityKey, ModelId>,
    state_offsets: HashMap<EntityKey, u64>,
    materialized_types: HashMap<(CollectionId, String), MaterializedType>,
}

struct ValidatedState {
    head: BTreeSet<EventId>,
    memberships: BTreeSet<ModelId>,
}

impl DumpValidator {
    fn accept(&mut self, record: &DumpRecord, line: u64, offset: u64) -> Result<(), DumpError> {
        if !self.saw_header {
            let DumpRecord::Header { format, format_version, protocol_version, producer_version, source_engine, .. } = record else {
                return Err(invalid(line, "the first record must be a header"));
            };
            if format != DUMP_FORMAT {
                return Err(invalid(line, format!("unsupported dump format {format:?}")));
            }
            if *format_version != DUMP_FORMAT_VERSION {
                return Err(invalid(line, format!("unsupported dump format version {format_version}")));
            }
            if *protocol_version != PROTOCOL_VERSION {
                return Err(invalid(
                    line,
                    format!("dump protocol version {protocol_version} is incompatible with this protocol version {PROTOCOL_VERSION}"),
                ));
            }
            if producer_version.is_empty() {
                return Err(invalid(line, "producer version must not be empty"));
            }
            validate_source_engine(source_engine, line)?;
            self.saw_header = true;
            return Ok(());
        }

        match record {
            DumpRecord::Header { .. } => Err(invalid(line, "duplicate header")),
            DumpRecord::Event { .. } => self.accept_event(record.clone().into_event(line)?, line, offset),
            DumpRecord::State { .. } => self.accept_state(record.clone().into_state(line)?, line, offset),
            DumpRecord::End { .. } => unreachable!("end records are handled by DumpReader"),
        }
    }

    fn accept_event(&mut self, event: Attested<Event>, line: u64, offset: u64) -> Result<(), DumpError> {
        self.check_collection(&event.payload.collection, event.payload.entity_id, line)?;
        let id = event.payload.id();
        let key = (event.payload.collection.clone(), event.payload.entity_id);
        if self.events.insert(id.clone(), key.clone()).is_some() {
            return Err(invalid(line, format!("duplicate event {id}")));
        }
        self.event_offsets.insert(id.clone(), offset);

        let memberships = event.payload.operations.memberships().copied().collect::<Vec<_>>();
        if event.payload.parent.is_empty() {
            let [Membership::Add(model)] = memberships.as_slice() else {
                return Err(invalid(line, "a creation event must contain exactly one membership addition"));
            };
            self.validate_model_binding(&event.payload.collection, *model, line)?;
            if self.creation_memberships.insert(key.clone(), *model).is_some() {
                return Err(invalid(line, format!("{}/{} has more than one creation event", key.0, key.1)));
            }
        } else if !memberships.is_empty() {
            return Err(invalid(line, "membership changes are only valid on a creation event"));
        }

        let parents = event.payload.parent.iter().cloned().collect::<BTreeSet<_>>();
        self.event_parents.insert(id.clone(), parents.clone());
        self.entity_events.entry(key.clone()).or_default().insert(id);
        self.entity_parents.entry(key).or_default().extend(parents);
        Ok(())
    }

    fn accept_state(&mut self, state: Attested<EntityState>, line: u64, offset: u64) -> Result<(), DumpError> {
        self.check_collection(&state.payload.collection, state.payload.entity_id, line)?;
        let key = (state.payload.collection.clone(), state.payload.entity_id);
        let validated = ValidatedState {
            head: state.payload.state.head.iter().cloned().collect(),
            memberships: state.payload.state.memberships.clone(),
        };
        if self.states.insert(key.clone(), validated).is_some() {
            return Err(invalid(line, format!("duplicate state {}/{}", state.payload.collection, state.payload.entity_id)));
        }
        self.state_offsets.insert(key, offset);
        self.validate_materialization(&state, line)
    }

    fn validate_model_binding(&self, collection: &CollectionId, model: ModelId, line: u64) -> Result<(), DumpError> {
        match schema::system_model_id(collection.as_str()) {
            Some(expected) if expected != model => {
                Err(invalid(line, format!("built-in collection {collection} must use model {expected}, not {model}")))
            }
            Some(_) => Ok(()),
            None if model.system_model().is_some() => {
                Err(invalid(line, format!("ordinary collection {collection} cannot use built-in model {model}")))
            }
            None => Ok(()),
        }
    }

    fn validate_materialization(&mut self, state: &Attested<EntityState>, line: u64) -> Result<(), DumpError> {
        let mut state_properties = HashSet::new();
        for (backend_name, buffer) in state.payload.state.state_buffers.iter() {
            let backend = backend_from_string(backend_name, Some(buffer)).map_err(|error| invalid(line, error.to_string()))?;
            for (property, value) in backend.property_values() {
                validate_portable_property(&property, line)?;
                if !state_properties.insert(property.clone()) {
                    return Err(invalid(
                        line,
                        format!(
                            "state {}/{} materializes property {property:?} from more than one backend",
                            state.payload.collection, state.payload.entity_id
                        ),
                    ));
                }
                let Some(value) = value else {
                    continue;
                };
                let observed = MaterializedType::of(&value);
                let key = (state.payload.collection.clone(), property.clone());
                if let Some(expected) = self.materialized_types.insert(key, observed) {
                    if expected != observed {
                        return Err(invalid(
                            line,
                            format!(
                                "collection {} materializes property {property:?} as both {expected:?} and {observed:?}",
                                state.payload.collection
                            ),
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    fn check_collection(&mut self, collection: &CollectionId, entity: EntityId, line: u64) -> Result<(), DumpError> {
        validate_portable_collection(collection, line)?;
        self.collections.insert(collection.clone());
        if let Some(previous) = self.entity_collections.insert(entity, collection.clone()) {
            if previous != *collection {
                return Err(invalid(line, format!("entity {entity} appears in both {previous} and {collection}")));
            }
        }
        Ok(())
    }

    fn finish(&self, summary: DumpSummary, line: u64) -> Result<(), DumpError> {
        if !self.saw_header {
            return Err(invalid(line, "dump has no header"));
        }
        let actual = DumpSummary { states: self.states.len() as u64, events: self.events.len() as u64 };
        if summary != actual {
            return Err(invalid(line, format!("end counts do not match records: declared {summary:?}, observed {actual:?}")));
        }
        for collection in &self.collections {
            let event_table = CollectionId::from(format!("{collection}_event"));
            if self.collections.contains(&event_table) {
                return Err(invalid(line, format!("collection {event_table} collides with the event table for collection {collection}")));
            }
        }
        for (event, parents) in &self.event_parents {
            let owner = self.events.get(event).expect("event parents are recorded with their event");
            for parent in parents {
                let Some(parent_owner) = self.events.get(parent) else {
                    return Err(invalid(line, format!("{}/{} refers to missing event {parent}", owner.0, owner.1)));
                };
                if parent_owner != owner {
                    return Err(invalid(
                        line,
                        format!("{}/{} refers to event {parent} owned by {}/{}", owner.0, owner.1, parent_owner.0, parent_owner.1),
                    ));
                }
            }
        }
        for key in self.states.keys() {
            if !self.entity_events.contains_key(key) {
                return Err(invalid(line, format!("{}/{} has a state row but no events", key.0, key.1)));
            }
        }
        for (key, events) in &self.entity_events {
            let Some(state) = self.states.get(key) else {
                return Err(invalid(line, format!("{}/{} has events but no state row", key.0, key.1)));
            };
            let Some(model) = self.creation_memberships.get(key) else {
                return Err(invalid(line, format!("{}/{} has no creation event", key.0, key.1)));
            };
            let expected_memberships = BTreeSet::from([*model]);
            if state.memberships != expected_memberships {
                return Err(invalid(
                    line,
                    format!(
                        "{}/{} state memberships do not match its event history: state={:?}, events={expected_memberships:?}",
                        key.0, key.1, state.memberships
                    ),
                ));
            }
            let parents = self.entity_parents.get(key).cloned().unwrap_or_default();
            let frontier = events.difference(&parents).cloned().collect::<BTreeSet<_>>();
            if state.head != frontier {
                return Err(invalid(
                    line,
                    format!(
                        "{}/{} state head does not match its event DAG frontier: state={:?}, events={frontier:?}",
                        key.0, key.1, state.head
                    ),
                ));
            }
            self.topological_order(key, events, line)?;
        }
        Ok(())
    }

    fn entity_plans(&self, line: u64) -> Result<Vec<CurrentEntityPlan>, DumpError> {
        let mut keys = self.entity_events.keys().cloned().collect::<Vec<_>>();
        keys.sort();
        keys.into_iter()
            .map(|key| {
                let events = self.entity_events.get(&key).expect("entity key came from entity_events");
                let order = self.topological_order(&key, events, line)?;
                let events = order
                    .into_iter()
                    .map(|event| {
                        let offset = *self.event_offsets.get(&event).expect("every accepted event has an offset");
                        (event, offset)
                    })
                    .collect();
                let state_offset = *self.state_offsets.get(&key).expect("finish proved that every event entity has a state");
                Ok(CurrentEntityPlan { collection: key.0, entity_id: key.1, events, state_offset })
            })
            .collect()
    }

    fn topological_order(&self, key: &EntityKey, events: &BTreeSet<EventId>, line: u64) -> Result<Vec<EventId>, DumpError> {
        let mut remaining_parents = BTreeMap::<EventId, usize>::new();
        let mut children = BTreeMap::<EventId, BTreeSet<EventId>>::new();
        for event in events {
            let parents = self.event_parents.get(event).expect("every event records its parents");
            remaining_parents.insert(event.clone(), parents.len());
            for parent in parents {
                children.entry(parent.clone()).or_default().insert(event.clone());
            }
        }
        let mut ready = remaining_parents.iter().filter_map(|(event, count)| (*count == 0).then(|| event.clone())).collect::<BTreeSet<_>>();
        let mut order = Vec::with_capacity(events.len());
        while let Some(event) = ready.pop_first() {
            order.push(event.clone());
            for child in children.get(&event).into_iter().flatten() {
                let count = remaining_parents.get_mut(child).expect("child belongs to entity");
                *count -= 1;
                if *count == 0 {
                    ready.insert(child.clone());
                }
            }
        }
        if order.len() != events.len() {
            return Err(invalid(line, format!("{}/{} event graph contains a cycle", key.0, key.1)));
        }
        Ok(order)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MaterializedType {
    Varchar,
    SmallInt,
    Integer,
    BigInt,
    DoublePrecision,
    Boolean,
    Bytea,
    Json,
}

impl MaterializedType {
    fn of(value: &Value) -> Self {
        match ValueType::of(value) {
            ValueType::String | ValueType::EntityId => Self::Varchar,
            ValueType::I16 => Self::SmallInt,
            ValueType::I32 => Self::Integer,
            ValueType::I64 => Self::BigInt,
            ValueType::F64 => Self::DoublePrecision,
            ValueType::Bool => Self::Boolean,
            ValueType::Object | ValueType::Binary => Self::Bytea,
            ValueType::Json => Self::Json,
        }
    }
}

fn storage_error(error: ankurah_core_0_10::error::RetrievalError) -> DumpError { DumpError::Storage(error.to_string()) }

pub(crate) fn invalid(line: u64, message: impl Into<String>) -> DumpError { DumpError::InvalidRecord { line, message: message.into() } }

fn validate_source_engine(source_engine: &str, line: u64) -> Result<(), DumpError> {
    if matches!(source_engine, "postgres" | "sqlite" | "sled") {
        Ok(())
    } else {
        Err(invalid(line, format!("unsupported source engine {source_engine:?}")))
    }
}

fn validate_portable_collection(id: &CollectionId, line: u64) -> Result<(), DumpError> {
    let name = id.as_str();
    if name.is_empty() || name.len() > 57 {
        return Err(invalid(line, format!("collection name must contain 1 to 57 UTF-8 bytes: {name:?}")));
    }
    if !name.chars().all(|character| character.is_alphanumeric() || matches!(character, '_' | '.' | ':')) {
        return Err(invalid(line, format!("collection name contains non-portable characters: {name:?}")));
    }
    if name.starts_with(schema::RESERVED_COLLECTION_PREFIX) && schema::system_model_id(name).is_none() {
        return Err(invalid(line, format!("collection name uses Ankurah's reserved prefix: {name:?}")));
    }
    Ok(())
}

fn validate_portable_property(name: &str, line: u64) -> Result<(), DumpError> {
    const RESERVED: &[&str] = &["id", "state_buffer", "memberships", "head", "attestations"];
    if name.is_empty() || name.len() > 63 {
        return Err(invalid(line, format!("property name must contain 1 to 63 UTF-8 bytes: {name:?}")));
    }
    if RESERVED.contains(&name) {
        return Err(invalid(line, format!("property name is reserved by native storage: {name:?}")));
    }
    if !name.chars().all(|character| character.is_alphanumeric() || matches!(character, '_' | '.' | ':')) {
        return Err(invalid(line, format!("property name contains non-portable characters: {name:?}")));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const FORMAT_2_FIXTURE_HEX: &str = concat!(
        "414b44554d500d0a000000020000000000000092a7646b696e646668656164657266666f726d617475616e6b757261682d70",
        "6f727461626c652d64756d706e666f726d61745f76657273696f6e027070726f746f636f6c5f76657273696f6e017070726f",
        "64756365725f76657273696f6e66302e31302e3077637265617465645f61745f756e69785f7365636f6e6473016d736f7572",
        "63655f656e67696e656673716c69746500000000000000c0a7646b696e64656576656e746269645820242e7f1f7ae236ae97",
        "fc7b7f2bc9eb805b04fd5e1dadf6f1a26a6f93a7179e0f6a636f6c6c656374696f6e65616c62756d69656e746974795f6964",
        "50010101010101010101010101010101016a6f7065726174696f6e7381a2696f7065726174696f6e6e6d656d626572736869",
        "705f616464656d6f64656ca2646b696e6466656e74697479626964500202020202020202020202020202020266706172656e",
        "74806c6174746573746174696f6e738000000000000000aba7646b696e646573746174656a636f6c6c656374696f6e65616c",
        "62756d69656e746974795f696450010101010101010101010101010101016d73746174655f62756666657273a06b6d656d62",
        "6572736869707381a2646b696e6466656e746974796269645002020202020202020202020202020202646865616481582024",
        "2e7f1f7ae236ae97fc7b7f2bc9eb805b04fd5e1dadf6f1a26a6f93a7179e0f6c6174746573746174696f6e73800000000000",
        "000063a4646b696e6463656e646673746174657301666576656e747301667368613235367840636237383961346633653330",
        "3639363430313530323334353436613865313634613863633061323635653137303533633432353462303834363839336430",
        "3733",
    );

    #[test]
    fn format_2_wire_fixture_stays_stable() {
        let collection = CollectionId::from("album");
        let entity_id = EntityId::from_bytes([1; 16]);
        let model = ModelId::EntityId(EntityId::from_bytes([2; 16]));
        let event = Event {
            collection: collection.clone(),
            entity_id,
            operations: OperationSet(vec![Operation::Membership(Membership::Add(model))]),
            parent: Clock::default(),
        };
        let event_id = event.id();
        let event = DumpRecord::from_event(Attested { payload: event, attestations: AttestationSet::default() }).unwrap();
        let state = DumpRecord::from_state(Attested {
            payload: EntityState {
                collection,
                entity_id,
                state: State { state_buffers: StateBuffers::default(), memberships: BTreeSet::from([model]), head: Clock::from(event_id) },
            },
            attestations: AttestationSet::default(),
        })
        .unwrap();

        let mut archive = Vec::new();
        let mut checksum = Sha256::new();
        write_prefix(&mut archive, &mut checksum).unwrap();
        write_hashed_record(
            &mut archive,
            &mut checksum,
            &DumpRecord::Header {
                format: DUMP_FORMAT.to_owned(),
                format_version: DUMP_FORMAT_VERSION,
                protocol_version: PROTOCOL_VERSION,
                producer_version: "0.10.0".to_owned(),
                created_at_unix_seconds: 1,
                source_engine: "sqlite".to_owned(),
            },
        )
        .unwrap();
        write_hashed_record(&mut archive, &mut checksum, &event).unwrap();
        write_hashed_record(&mut archive, &mut checksum, &state).unwrap();
        let sha256 = digest_hex(checksum.finalize().as_slice());
        write_record(&mut archive, &DumpRecord::End { states: 1, events: 1, sha256 }).unwrap();

        assert_eq!(digest_hex(&archive), FORMAT_2_FIXTURE_HEX);

        let mut fixture = NamedTempFile::new().unwrap();
        fixture.write_all(&archive).unwrap();
        fixture.flush().unwrap();
        let (summary, _, _) = inspect_dump(fixture.reopen().unwrap()).unwrap();
        assert_eq!(summary, DumpSummary { states: 1, events: 1 });
    }
}
