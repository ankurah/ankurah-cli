//! Protocol generation 0 (Ankurah 0.9.x) to generation 1 (0.10.x).

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    sync::{Arc, RwLock},
};

use ankurah_core_0_10::{
    entity::Entity,
    error::RetrievalError,
    policy::{PermissiveAgent, DEFAULT_CONTEXT},
    property::backend::{backend_from_string, LWWBackend, PropertyBackend},
    retrieval::GetEvents,
    storage::{StorageCollection, StorageDump, StorageDumpItem, StorageEngine},
    system::SYSTEM_COLLECTION_ID,
    value::Value,
    Node,
};
use ankurah_proto_0_10::{Attested, Clock, EntityState, Event, EventId, Membership, ModelId, Operation, OperationSet, RegisterModel};
use ankurah_storage_sqlite_0_10::SqliteStorageEngine;
use async_trait::async_trait;
use futures_util::{pin_mut, StreamExt};
use tempfile::TempDir;

use crate::dump::{
    invalid,
    v1::{materialized_values, PreparedV1, V0EntityPlan},
    DumpError, DumpSummary, LoadOptions,
};

pub(crate) struct PreparedMigration {
    staging: Arc<SqliteStorageEngine>,
    _staging_directory: TempDir,
}

pub(crate) async fn prepare(prepared: PreparedV1, options: LoadOptions) -> Result<PreparedMigration, DumpError> {
    if prepared.has_attestations() && !options.drop_legacy_attestations {
        return Err(DumpError::LegacyAttestations);
    }

    let domain_entities = preflight(&prepared)?;
    let staging_directory = tempfile::tempdir()?;
    let staging = Arc::new(
        SqliteStorageEngine::open(staging_directory.path().join("migration.sqlite"))
            .await
            .map_err(|error| DumpError::Storage(error.to_string()))?,
    );
    let model_ids = register_model_shells(staging.clone(), &domain_entities).await?;

    for plan in domain_entities {
        let model = *model_ids
            .get(plan.collection.as_str())
            .ok_or_else(|| invalid(0, format!("registration did not return model {}", plan.collection)))?;
        let (events, state) = translate_entity(&prepared, plan, model).await?;
        let collection = staging.collection(&state.payload.collection).await.map_err(|error| DumpError::Storage(error.to_string()))?;

        for event in &events {
            if !collection.add_event(event).await.map_err(|error| DumpError::Storage(error.to_string()))? {
                return Err(invalid(0, format!("translated event {} collides in migration staging", event.payload.id())));
            }
        }
        if !collection.set_state(state).await.map_err(|error| DumpError::Storage(error.to_string()))? {
            return Err(invalid(0, "translated state did not change migration staging"));
        }
    }

    Ok(PreparedMigration { staging, _staging_directory: staging_directory })
}

pub(crate) async fn load<E>(engine: Arc<E>, prepared: PreparedMigration) -> Result<DumpSummary, DumpError>
where E: StorageDump + 'static {
    ensure_target_empty(engine.as_ref()).await?;
    // A destination storage failure can still leave a partial target. That is
    // a hard load failure and requires recreating the blank destination.
    copy_staging(prepared.staging.as_ref(), engine.as_ref()).await
}

fn preflight(prepared: &PreparedV1) -> Result<Vec<&V0EntityPlan>, DumpError> {
    let mut domain = Vec::new();
    for plan in prepared.entities() {
        if plan.collection.as_str() == SYSTEM_COLLECTION_ID {
            continue;
        }
        if plan.collection.as_str().starts_with("_ankurah_") {
            return Err(DumpError::LegacyCollection(plan.collection.to_string()));
        }
        let state = prepared.read_state(plan.state_offset)?;
        for property in materialized_values(&state.state_buffers, 0)?.keys() {
            if property == "memberships" {
                return Err(invalid(
                    0,
                    format!("legacy property {}/memberships conflicts with a protocol-1 storage column", plan.collection),
                ));
            }
        }
        domain.push(plan);
    }
    Ok(domain)
}

async fn ensure_target_empty<E: StorageDump>(engine: &E) -> Result<(), DumpError> {
    let items = engine.dump().await.map_err(|error| DumpError::Storage(error.to_string()))?;
    pin_mut!(items);
    if let Some(item) = items.next().await {
        item.map_err(|error| DumpError::Storage(error.to_string()))?;
        return Err(DumpError::TargetNotEmpty);
    }
    Ok(())
}

async fn copy_staging<S: StorageDump, E: StorageEngine>(staging: &S, target: &E) -> Result<DumpSummary, DumpError> {
    let items = staging.dump().await.map_err(|error| DumpError::Storage(error.to_string()))?;
    pin_mut!(items);
    let mut collections = HashMap::<ankurah_proto_0_10::CollectionId, Arc<dyn StorageCollection>>::new();
    let mut summary = DumpSummary { events: 0, states: 0 };
    while let Some(item) = items.next().await {
        match item.map_err(|error| DumpError::Storage(error.to_string()))? {
            StorageDumpItem::Event(event) => {
                let collection = target_collection(target, &mut collections, &event.payload.collection).await?;
                if !collection.add_event(&event).await.map_err(|error| DumpError::Storage(error.to_string()))? {
                    return Err(DumpError::Storage(format!("staged event {} already exists in the blank target", event.payload.id())));
                }
                summary.events += 1;
            }
            StorageDumpItem::State(state) => {
                let collection = target_collection(target, &mut collections, &state.payload.collection).await?;
                if !collection.set_state(state).await.map_err(|error| DumpError::Storage(error.to_string()))? {
                    return Err(DumpError::Storage("staged state did not change the blank target".to_owned()));
                }
                summary.states += 1;
            }
        }
    }
    Ok(summary)
}

async fn target_collection<E: StorageEngine>(
    engine: &E,
    collections: &mut HashMap<ankurah_proto_0_10::CollectionId, Arc<dyn StorageCollection>>,
    id: &ankurah_proto_0_10::CollectionId,
) -> Result<Arc<dyn StorageCollection>, DumpError> {
    if let Some(collection) = collections.get(id) {
        return Ok(collection.clone());
    }
    let collection = engine.collection(id).await.map_err(|error| DumpError::Storage(error.to_string()))?;
    collections.insert(id.clone(), collection.clone());
    Ok(collection)
}

async fn register_model_shells<E>(engine: Arc<E>, entities: &[&V0EntityPlan]) -> Result<BTreeMap<String, ModelId>, DumpError>
where E: StorageEngine + Send + Sync + 'static {
    let labels = entities.iter().map(|plan| plan.collection.to_string()).collect::<BTreeSet<_>>();
    let node = Node::new_durable(engine, PermissiveAgent::new());
    node.system.create().await.map_err(|error| DumpError::Storage(error.to_string()))?;
    let models = labels
        .iter()
        .map(|label| RegisterModel { label: label.clone(), name: label.clone(), explicit_id: None, properties: Vec::new() })
        .collect();
    let registered = node.catalog.register_schema(&DEFAULT_CONTEXT, models).await.map_err(|error| DumpError::Storage(error.to_string()))?;

    let mut resolved = BTreeMap::new();
    for model in registered {
        if resolved.insert(model.label.clone(), ModelId::EntityId(model.id)).is_some() {
            return Err(invalid(0, format!("registration returned duplicate model label {:?}", model.label)));
        }
    }
    for label in labels {
        if !resolved.contains_key(&label) {
            return Err(invalid(0, format!("registration omitted model label {label:?}")));
        }
    }
    drop(node);
    Ok(resolved)
}

async fn translate_entity(
    prepared: &PreparedV1,
    plan: &V0EntityPlan,
    model: ModelId,
) -> Result<(Vec<Attested<Event>>, Attested<EntityState>), DumpError> {
    let entity = Entity::create(plan.entity_id, plan.collection.clone());
    let getter = TranslatedEvents::default();
    let mut id_map = HashMap::<EventId, EventId>::new();
    let mut translated = Vec::with_capacity(plan.events.len());
    let mut legacy_parents = HashMap::<EventId, Clock>::new();
    let mut legacy_lww_candidates = BTreeMap::<String, BTreeMap<EventId, Option<Value>>>::new();

    for (expected_id, offset) in &plan.events {
        let old = prepared.read_event(*offset)?;
        if &old.id != expected_id || old.collection != plan.collection || old.entity_id != plan.entity_id {
            return Err(invalid(0, "validated protocol-0 event changed while preparing migration"));
        }
        record_legacy_lww_candidates(&old, &legacy_parents, &mut legacy_lww_candidates)?;
        legacy_parents.insert(old.id.clone(), old.parent.clone());
        let parent = Clock::new(
            old.parent
                .iter()
                .map(|id| {
                    id_map.get(id).cloned().ok_or_else(|| invalid(0, format!("protocol-0 event {} precedes its parent {id}", old.id)))
                })
                .collect::<Result<Vec<_>, _>>()?,
        );
        let mut operations = OperationSet::from_backends(old.operations);
        if parent.is_empty() {
            operations.push(Operation::Membership(Membership::Add(model)));
        }
        let event = Event { collection: plan.collection.clone(), entity_id: plan.entity_id, operations, parent };
        let new_id = event.id();
        if id_map.insert(old.id, new_id.clone()).is_some() {
            return Err(invalid(0, "protocol-0 event was translated more than once"));
        }
        getter.insert(event.clone());
        if !entity.apply_event(&getter, &event).await.map_err(|error| invalid(0, error.to_string()))? {
            return Err(invalid(0, format!("translated event {new_id} did not advance replay state")));
        }
        translated.push(Attested::opt(event, None));
    }

    let old_state = prepared.read_state(plan.state_offset)?;
    if old_state.collection != plan.collection || old_state.entity_id != plan.entity_id {
        return Err(invalid(0, "validated protocol-0 state changed while preparing migration"));
    }
    let expected_head = Clock::new(
        old_state
            .head
            .iter()
            .map(|id| id_map.get(id).cloned().ok_or_else(|| invalid(0, format!("protocol-0 state refers to untranslated event {id}"))))
            .collect::<Result<Vec<_>, _>>()?,
    );
    let rebuilt = entity.to_state().map_err(|error| invalid(0, error.to_string()))?;
    if rebuilt.head != expected_head {
        return Err(invalid(
            0,
            format!("translated {}/{} produced head {}, expected {expected_head}", plan.collection, plan.entity_id, rebuilt.head),
        ));
    }
    if rebuilt.memberships != BTreeSet::from([model]) {
        return Err(invalid(0, format!("translated {}/{} did not retain its model membership", plan.collection, plan.entity_id)));
    }
    let old_values = materialized_values(&old_state.state_buffers, 0)?;
    let legacy_lww = match old_state.state_buffers.get("lww") {
        Some(buffer) => {
            let backend = backend_from_string("lww", Some(buffer)).map_err(|error| invalid(0, error.to_string()))?;
            Arc::downcast::<LWWBackend>(backend.as_arc_dyn_any()).map_err(|_| invalid(0, "legacy lww backend did not decode as LWW"))?
        }
        None => Arc::new(LWWBackend::new()),
    };
    let legacy_lww_values = validate_legacy_lww_state(legacy_lww.as_ref(), &legacy_lww_candidates)?;
    if !legacy_lww_values.is_empty() {
        let backend = LWWBackend::new();
        for (property, value) in legacy_lww_values {
            backend.set(property, value);
        }
        let operations = backend
            .to_operations()
            .map_err(|error| invalid(0, error.to_string()))?
            .ok_or_else(|| invalid(0, "legacy LWW state produced no reconciliation operation"))?;
        let event = Event {
            collection: plan.collection.clone(),
            entity_id: plan.entity_id,
            operations: OperationSet::from_backends(BTreeMap::from([("lww".to_owned(), operations)])),
            parent: rebuilt.head,
        };
        getter.insert(event.clone());
        if !entity.apply_event(&getter, &event).await.map_err(|error| invalid(0, error.to_string()))? {
            return Err(invalid(0, "LWW reconciliation event did not advance replay state"));
        }
        translated.push(Attested::opt(event, None));
    }

    let rebuilt = entity.to_state().map_err(|error| invalid(0, error.to_string()))?;
    let new_values = materialized_values(&rebuilt.state_buffers.0, 0)?;
    if new_values != old_values {
        return Err(invalid(0, format!("translated {}/{} does not materialize the same values", plan.collection, plan.entity_id)));
    }

    Ok((translated, Attested::opt(EntityState { entity_id: plan.entity_id, collection: plan.collection.clone(), state: rebuilt }, None)))
}

fn record_legacy_lww_candidates(
    event: &crate::dump::v1::V0Event,
    parent_graph: &HashMap<EventId, Clock>,
    candidates: &mut BTreeMap<String, BTreeMap<EventId, Option<Value>>>,
) -> Result<(), DumpError> {
    let Some(operations) = event.operations.get("lww") else {
        return Ok(());
    };
    let backend = LWWBackend::new();
    backend.apply_operations(operations).map_err(|error| invalid(0, error.to_string()))?;
    let changed_values = backend.property_values();
    let prior_candidates =
        changed_values.keys().filter_map(|property| candidates.get(property)).flat_map(BTreeMap::keys).cloned().collect::<HashSet<_>>();
    let ancestors = reachable_candidates(&event.id, &event.parent, parent_graph, &prior_candidates)?;
    for (property, value) in changed_values {
        let property_candidates = candidates.entry(property).or_default();
        property_candidates.retain(|candidate, _| !ancestors.contains(candidate));
        property_candidates.insert(event.id.clone(), value);
    }
    Ok(())
}

fn reachable_candidates(
    event_id: &EventId,
    parents: &Clock,
    parent_graph: &HashMap<EventId, Clock>,
    candidates: &HashSet<EventId>,
) -> Result<HashSet<EventId>, DumpError> {
    if candidates.is_empty() {
        return Ok(HashSet::new());
    }
    let mut found = HashSet::new();
    let mut visited = HashSet::new();
    let mut stack = parents.iter().cloned().collect::<Vec<_>>();
    while let Some(event) = stack.pop() {
        if !visited.insert(event.clone()) {
            continue;
        }
        if candidates.contains(&event) {
            found.insert(event.clone());
            if found.len() == candidates.len() {
                break;
            }
        }
        let parents =
            parent_graph.get(&event).ok_or_else(|| invalid(0, format!("protocol-0 event {event_id} precedes its parent {event}")))?;
        stack.extend(parents.iter().cloned());
    }
    Ok(found)
}

fn validate_legacy_lww_state(
    state: &LWWBackend,
    candidates: &BTreeMap<String, BTreeMap<EventId, Option<Value>>>,
) -> Result<BTreeMap<String, Option<Value>>, DumpError> {
    let expected = candidates
        .iter()
        .map(|(property, candidates)| {
            let (_, value) = candidates.last_key_value().expect("a property candidate set is never empty");
            (property.clone(), value.clone())
        })
        .collect::<BTreeMap<_, _>>();
    let actual = state.property_values();
    if actual != expected {
        return Err(invalid(0, "legacy LWW state does not match its protocol-0 event history"));
    }
    for (property, candidates) in candidates {
        let (event_id, _) = candidates.last_key_value().expect("a property candidate set is never empty");
        let provenance = state.get_event_id(property);
        let unknown_legacy_provenance = Some(EventId::from_bytes([0; 32]));
        if provenance != Some(event_id.clone()) && provenance != unknown_legacy_provenance {
            return Err(invalid(0, format!("legacy LWW property {property:?} has provenance outside its protocol-0 winning event")));
        }
    }
    Ok(actual)
}

#[derive(Default)]
struct TranslatedEvents(RwLock<HashMap<EventId, Event>>);

impl TranslatedEvents {
    fn insert(&self, event: Event) { self.0.write().unwrap().insert(event.id(), event); }
}

#[async_trait]
impl GetEvents for TranslatedEvents {
    async fn get_event(&self, event_id: &EventId) -> Result<Event, RetrievalError> {
        self.0.read().unwrap().get(event_id).cloned().ok_or_else(|| RetrievalError::EventNotFound(event_id.clone()))
    }

    async fn event_stored(&self, event_id: &EventId) -> Result<bool, RetrievalError> { Ok(self.0.read().unwrap().contains_key(event_id)) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn candidate_reachability_walks_direct_parent_edges() {
        let root = EventId::from_bytes([1; 32]);
        let middle = EventId::from_bytes([2; 32]);
        let tip = EventId::from_bytes([3; 32]);
        let graph = HashMap::from([(root.clone(), Clock::new([])), (middle.clone(), Clock::from(root.clone()))]);
        let candidates = HashSet::from([root.clone(), middle.clone()]);

        let reachable = reachable_candidates(&tip, &Clock::from(middle.clone()), &graph, &candidates).unwrap();

        assert_eq!(reachable, candidates);
    }
}
