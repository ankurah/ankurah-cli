//! Reader and validator for the dump format emitted by Ankurah 0.9.x.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fs::File,
    io::{BufRead, BufReader, Read, Seek, SeekFrom, Write},
    path::Path,
    sync::Mutex,
};

use ankurah_core_0_10::{
    property::backend::backend_from_string,
    value::{Value, ValueType},
};
use ankurah_proto_0_10::{Attestation, AttestationSet, BackendOperation, Clock, CollectionId, EntityId, EventId};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;

use super::{digest_hex, invalid, validate_portable_collection, validate_source_engine, DumpError, DumpSummary, DUMP_FORMAT};

pub(crate) const DUMP_FORMAT_VERSION: u32 = 1;

pub(crate) struct PreparedV1 {
    record_reader: Mutex<File>,
    file_length: u64,
    _spool: NamedTempFile,
    summary: DumpSummary,
    entities: Vec<V0EntityPlan>,
    has_attestations: bool,
}

impl PreparedV1 {
    pub(crate) fn open(source: &Path) -> Result<Self, DumpError> {
        let mut source = File::open(source)?;
        let mut spool = NamedTempFile::new()?;
        std::io::copy(&mut source, &mut spool)?;
        spool.as_file_mut().flush()?;
        let inspected = inspect(spool.reopen()?)?;
        let file_length = spool.as_file().metadata()?.len();
        let record_reader = Mutex::new(spool.reopen()?);
        Ok(Self {
            record_reader,
            file_length,
            _spool: spool,
            summary: inspected.summary,
            entities: inspected.entities,
            has_attestations: inspected.has_attestations,
        })
    }

    pub(crate) fn summary(&self) -> DumpSummary { self.summary }

    pub(crate) fn has_attestations(&self) -> bool { self.has_attestations }

    pub(crate) fn entities(&self) -> &[V0EntityPlan] { &self.entities }

    pub(crate) fn read_event(&self, offset: u64) -> Result<V0Event, DumpError> {
        match self.read_record(offset)? {
            record @ V1Record::Event { .. } => record.into_event(0),
            _ => Err(invalid(0, "migration event offset does not point to an event")),
        }
    }

    pub(crate) fn read_state(&self, offset: u64) -> Result<V0State, DumpError> {
        match self.read_record(offset)? {
            record @ V1Record::State { .. } => record.into_state(0),
            _ => Err(invalid(0, "migration state offset does not point to a state")),
        }
    }

    fn read_record(&self, offset: u64) -> Result<V1Record, DumpError> {
        if offset >= self.file_length {
            return Err(invalid(0, "migration offset points beyond the validated dump"));
        }
        let mut file = self.record_reader.lock().map_err(|_| invalid(0, "migration spool reader lock is poisoned"))?;
        file.seek(SeekFrom::Start(offset))?;
        let mut reader = BufReader::new(&mut *file);
        let mut line = Vec::new();
        if reader.read_until(b'\n', &mut line)? == 0 {
            return Err(invalid(0, "migration offset points beyond the validated dump"));
        }
        serde_json::from_slice(&line).map_err(DumpError::from)
    }
}

#[derive(Debug)]
pub(crate) struct V0EntityPlan {
    pub(crate) collection: CollectionId,
    pub(crate) entity_id: EntityId,
    pub(crate) events: Vec<(EventId, u64)>,
    pub(crate) state_offset: u64,
}

pub(crate) struct V0Event {
    pub(crate) id: EventId,
    pub(crate) collection: CollectionId,
    pub(crate) entity_id: EntityId,
    pub(crate) operations: BTreeMap<String, Vec<BackendOperation>>,
    pub(crate) parent: Clock,
}

pub(crate) struct V0State {
    pub(crate) collection: CollectionId,
    pub(crate) entity_id: EntityId,
    pub(crate) state_buffers: BTreeMap<String, Vec<u8>>,
    pub(crate) head: Clock,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum V1Record {
    Header {
        format: String,
        format_version: u32,
        producer_version: String,
        created_at_unix_seconds: u64,
        source_engine: String,
    },
    Event {
        id: String,
        collection: String,
        entity_id: String,
        operations: BTreeMap<String, Vec<String>>,
        parent: Vec<String>,
        attestations: Vec<String>,
    },
    State {
        collection: String,
        entity_id: String,
        state_buffers: BTreeMap<String, String>,
        head: Vec<String>,
        attestations: Vec<String>,
    },
    End {
        states: u64,
        events: u64,
        sha256: String,
    },
}

impl V1Record {
    fn into_event(self, line: u64) -> Result<V0Event, DumpError> {
        let Self::Event { id, collection, entity_id, operations, parent, attestations } = self else {
            return Err(invalid(line, "record is not an event"));
        };
        decode_attestations(attestations, line)?;
        let declared_id = EventId::from_base64(id).map_err(|error| invalid(line, error.to_string()))?;
        let entity_id = EntityId::from_base64(entity_id).map_err(|error| invalid(line, error.to_string()))?;
        let parent = decode_clock(parent, line)?;
        let mut decoded_operations = BTreeMap::new();
        for (backend, diffs) in operations {
            let property_backend = backend_from_string(&backend, None).map_err(|error| invalid(line, error.to_string()))?;
            let diffs = diffs
                .into_iter()
                .map(|diff| decode_bytes(&diff, line).map(|diff| BackendOperation { diff }))
                .collect::<Result<Vec<_>, _>>()?;
            property_backend.apply_operations(&diffs).map_err(|error| invalid(line, error.to_string()))?;
            decoded_operations.insert(backend, diffs);
        }
        let calculated = v0_event_id(entity_id, &decoded_operations, &parent)?;
        if calculated != declared_id {
            return Err(invalid(line, format!("event id {declared_id} does not match its protocol-0 payload")));
        }
        Ok(V0Event { id: declared_id, collection: CollectionId::from(collection), entity_id, operations: decoded_operations, parent })
    }

    fn into_state(self, line: u64) -> Result<V0State, DumpError> {
        let Self::State { collection, entity_id, state_buffers, head, attestations } = self else {
            return Err(invalid(line, "record is not a state"));
        };
        decode_attestations(attestations, line)?;
        let mut decoded_buffers = BTreeMap::new();
        for (backend, encoded) in state_buffers {
            let buffer = decode_bytes(&encoded, line)?;
            backend_from_string(&backend, Some(&buffer)).map_err(|error| invalid(line, error.to_string()))?;
            decoded_buffers.insert(backend, buffer);
        }
        Ok(V0State {
            collection: CollectionId::from(collection),
            entity_id: EntityId::from_base64(entity_id).map_err(|error| invalid(line, error.to_string()))?,
            state_buffers: decoded_buffers,
            head: decode_clock(head, line)?,
        })
    }

    fn has_attestations(&self) -> bool {
        match self {
            Self::Event { attestations, .. } | Self::State { attestations, .. } => !attestations.is_empty(),
            Self::Header { .. } | Self::End { .. } => false,
        }
    }
}

#[derive(Serialize)]
struct V0OperationSet<'a>(&'a BTreeMap<String, Vec<BackendOperation>>);

fn v0_event_id(entity_id: EntityId, operations: &BTreeMap<String, Vec<BackendOperation>>, parent: &Clock) -> Result<EventId, DumpError> {
    let mut hasher = Sha256::new();
    hasher.update(bincode::serialize(&entity_id).map_err(|error| invalid(0, error.to_string()))?);
    hasher.update(bincode::serialize(&V0OperationSet(operations)).map_err(|error| invalid(0, error.to_string()))?);
    hasher.update(bincode::serialize(parent).map_err(|error| invalid(0, error.to_string()))?);
    Ok(EventId::from_bytes(hasher.finalize().into()))
}

struct Inspection {
    summary: DumpSummary,
    entities: Vec<V0EntityPlan>,
    has_attestations: bool,
}

fn inspect(file: File) -> Result<Inspection, DumpError> {
    let mut reader = BufReader::new(file);
    let mut checksum = Sha256::new();
    let mut validator = V1Validator::default();
    let mut line_number = 0;
    let mut offset = 0;
    loop {
        let mut line = Vec::new();
        if reader.read_until(b'\n', &mut line)? == 0 {
            return Err(DumpError::MissingEnd);
        }
        line_number += 1;
        let record: V1Record = serde_json::from_slice(&line).map_err(|error| invalid(line_number, error.to_string()))?;
        if let V1Record::End { states, events, sha256 } = &record {
            let actual = digest_hex(checksum.finalize().as_slice());
            if *sha256 != actual {
                return Err(DumpError::ChecksumMismatch { expected: sha256.clone(), actual });
            }
            let summary = DumpSummary { states: *states, events: *events };
            let entities = validator.finish(summary, line_number)?;
            let mut trailing = [0];
            if reader.read(&mut trailing)? != 0 {
                return Err(invalid(line_number + 1, "records follow the end record"));
            }
            return Ok(Inspection { summary, entities, has_attestations: validator.has_attestations });
        }
        checksum.update(&line);
        validator.accept(record, line_number, offset)?;
        offset += line.len() as u64;
    }
}

type EntityKey = (CollectionId, EntityId);

#[derive(Default)]
struct V1Validator {
    saw_header: bool,
    has_attestations: bool,
    collections: BTreeSet<CollectionId>,
    states: BTreeMap<EntityKey, V0StateMeta>,
    events: BTreeMap<EventId, EntityKey>,
    event_parents: BTreeMap<EventId, BTreeSet<EventId>>,
    event_offsets: BTreeMap<EventId, u64>,
    entity_events: BTreeMap<EntityKey, BTreeSet<EventId>>,
    entity_parents: BTreeMap<EntityKey, BTreeSet<EventId>>,
    entity_collections: HashMap<EntityId, CollectionId>,
    materialized_types: HashMap<(CollectionId, String), MaterializedType>,
}

struct V0StateMeta {
    head: BTreeSet<EventId>,
    offset: u64,
}

impl V1Validator {
    fn accept(&mut self, record: V1Record, line: u64, offset: u64) -> Result<(), DumpError> {
        if !self.saw_header {
            let V1Record::Header { format, format_version, producer_version, source_engine, .. } = &record else {
                return Err(invalid(line, "the first record must be a header"));
            };
            if format != DUMP_FORMAT {
                return Err(invalid(line, format!("unsupported dump format {format:?}")));
            }
            if *format_version != DUMP_FORMAT_VERSION {
                return Err(invalid(line, format!("unsupported dump format version {format_version}")));
            }
            if producer_version.is_empty() {
                return Err(invalid(line, "producer version must not be empty"));
            }
            validate_source_engine(source_engine, line)?;
            self.saw_header = true;
            return Ok(());
        }

        self.has_attestations |= record.has_attestations();
        match record {
            V1Record::Header { .. } => Err(invalid(line, "duplicate header")),
            V1Record::Event { .. } => self.accept_event(record.into_event(line)?, line, offset),
            V1Record::State { .. } => self.accept_state(record.into_state(line)?, line, offset),
            V1Record::End { .. } => unreachable!("end records are handled by inspect"),
        }
    }

    fn accept_event(&mut self, event: V0Event, line: u64, offset: u64) -> Result<(), DumpError> {
        self.check_collection(&event.collection, event.entity_id, line)?;
        let key = (event.collection.clone(), event.entity_id);
        if self.events.insert(event.id.clone(), key.clone()).is_some() {
            return Err(invalid(line, format!("duplicate event {}", event.id)));
        }
        let parents = event.parent.iter().cloned().collect::<BTreeSet<_>>();
        self.event_parents.insert(event.id.clone(), parents.clone());
        self.event_offsets.insert(event.id.clone(), offset);
        self.entity_events.entry(key.clone()).or_default().insert(event.id);
        self.entity_parents.entry(key).or_default().extend(parents);
        Ok(())
    }

    fn accept_state(&mut self, state: V0State, line: u64, offset: u64) -> Result<(), DumpError> {
        self.check_collection(&state.collection, state.entity_id, line)?;
        let key = (state.collection.clone(), state.entity_id);
        let meta = V0StateMeta { head: state.head.iter().cloned().collect(), offset };
        if self.states.insert(key, meta).is_some() {
            return Err(invalid(line, format!("duplicate state {}/{}", state.collection, state.entity_id)));
        }
        self.validate_materialization(&state, line)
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

    fn validate_materialization(&mut self, state: &V0State, line: u64) -> Result<(), DumpError> {
        let values = materialized_values(&state.state_buffers, line)?;
        for (property, value) in values {
            let Some(value) = value else { continue };
            let observed = MaterializedType::of(&value);
            let key = (state.collection.clone(), property.clone());
            if let Some(expected) = self.materialized_types.insert(key, observed) {
                if expected != observed {
                    return Err(invalid(
                        line,
                        format!("collection {} materializes property {property:?} as both {expected:?} and {observed:?}", state.collection),
                    ));
                }
            }
        }
        Ok(())
    }

    fn finish(&self, summary: DumpSummary, line: u64) -> Result<Vec<V0EntityPlan>, DumpError> {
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

        let mut plans = Vec::with_capacity(self.entity_events.len());
        for (key, events) in &self.entity_events {
            let Some(state) = self.states.get(key) else {
                return Err(invalid(line, format!("{}/{} has events but no state row", key.0, key.1)));
            };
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
            let order = self.topological_order(key, events, line)?;
            let roots = order.iter().filter(|event| self.event_parents.get(*event).is_some_and(BTreeSet::is_empty)).count();
            if roots != 1 {
                return Err(invalid(line, format!("{}/{} must have exactly one creation event; found {roots}", key.0, key.1)));
            }
            plans.push(V0EntityPlan {
                collection: key.0.clone(),
                entity_id: key.1,
                events: order
                    .into_iter()
                    .map(|event| {
                        let offset = *self.event_offsets.get(&event).expect("every event has an offset");
                        (event, offset)
                    })
                    .collect(),
                state_offset: state.offset,
            });
        }
        Ok(plans)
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

pub(crate) fn materialized_values(
    state_buffers: &BTreeMap<String, Vec<u8>>,
    line: u64,
) -> Result<BTreeMap<String, Option<Value>>, DumpError> {
    let mut values = BTreeMap::new();
    for (backend_name, buffer) in state_buffers {
        let backend = backend_from_string(backend_name, Some(buffer)).map_err(|error| invalid(line, error.to_string()))?;
        for (property, value) in backend.property_values() {
            validate_v0_property(&property, line)?;
            if values.insert(property.clone(), value).is_some() {
                return Err(invalid(line, format!("state materializes property {property:?} from more than one backend")));
            }
        }
    }
    Ok(values)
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

fn decode_attestations(attestations: Vec<String>, line: u64) -> Result<AttestationSet, DumpError> {
    Ok(AttestationSet(
        attestations.into_iter().map(|attestation| decode_bytes(&attestation, line).map(Attestation)).collect::<Result<Vec<_>, _>>()?,
    ))
}

fn decode_bytes(encoded: &str, line: u64) -> Result<Vec<u8>, DumpError> {
    URL_SAFE_NO_PAD.decode(encoded).map_err(|error| invalid(line, error.to_string()))
}

fn decode_clock(encoded: Vec<String>, line: u64) -> Result<Clock, DumpError> {
    let clock = Clock::from_strings(encoded.clone()).map_err(|error| invalid(line, error.to_string()))?;
    if clock.to_strings() != encoded {
        return Err(invalid(line, "clock entries must be sorted and deduplicated"));
    }
    Ok(clock)
}

fn validate_v0_property(name: &str, line: u64) -> Result<(), DumpError> {
    const RESERVED: &[&str] = &["id", "state_buffer", "head", "attestations"];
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
