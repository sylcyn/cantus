//! Minimal one-shot example: EF-Core-style typed `CantusEntity`, `TypedCollection<T>`,
//! LINQ-like fluent queries, batched `UnitOfWork::save_changes()`, local $O(1)$ equality
//! indexing, and synchronous `on_change` hooks.
//!
//! Run with:
//! `cargo run -p cantus-cadence --example typed_entities_and_queries`

use std::sync::{Arc, Mutex};

use cantus_cadence::{
    CadenceEngine, CadenceError, DeviceId, MemoryCadenceStore, OctaveId, OpusId, RecordId,
    cantus_entity,
};
use cantus_fermata::EpochKey;

#[derive(Debug, Clone)]
struct TodoItem {
    id: RecordId,
    title: String,
    category: String,
    done: bool,
    priority: i64,
    notes: String,
}

cantus_entity! {
    TodoItem, collection = "todos", id = id {
        title: String,
        category: String,
        done: bool,
        priority: i64,
        notes: String [collab],
    }
}

fn main() -> Result<(), CadenceError> {
    let t0: u64 = 1_766_600_000_000;
    let key = EpochKey::generate(1)?;
    let mut engine = CadenceEngine::new(
        MemoryCadenceStore::new(),
        OpusId::DEFAULT,
        OctaveId::DEFAULT,
        DeviceId::from_bytes([1; 16]),
        t0,
    );

    // 1. Attach a synchronous SaveChangesInterceptor-style hook and local O(1) index.
    let change_log = Arc::new(Mutex::new(Vec::<String>::new()));
    let log_sink = Arc::clone(&change_log);
    engine.on_change(move |ev| {
        if let Ok(mut g) = log_sink.lock() {
            g.push(format!(
                "{:?}:{:?} fields={:?}",
                ev.source, ev.kind, ev.changed_fields
            ));
        }
    });
    engine.index_field("todos", "category", &key)?;

    // 2. Batch multiple typed entities in one atomic UnitOfWork (`save_changes()`).
    let items = [
        TodoItem {
            id: RecordId::from_bytes([1; 16]),
            title: "Send Q4 Invoice".to_owned(),
            category: "work".to_owned(),
            done: false,
            priority: 3,
            notes: "Attach hours sheet".to_owned(),
        },
        TodoItem {
            id: RecordId::from_bytes([2; 16]),
            title: "Draft Architecture Notes".to_owned(),
            category: "work".to_owned(),
            done: false,
            priority: 2,
            notes: "Cover sync & offline modes".to_owned(),
        },
        TodoItem {
            id: RecordId::from_bytes([3; 16]),
            title: "Buy Coffee Beans".to_owned(),
            category: "home".to_owned(),
            done: false,
            priority: 1,
            notes: "Light roast".to_owned(),
        },
    ];
    let mut uow = engine.begin_unit_of_work(&key, t0 + 10);
    for item in &items {
        uow.save(item);
    }
    let summary = uow.save_changes()?;
    println!(
        "UnitOfWork committed {} ops across {} records in 1 atomic batch.",
        summary.emitted_ops, summary.affected_records
    );

    // 3. Fluent LINQ-like query backed by O(1) index on `category == "work"`.
    let urgent_work = engine
        .collection::<TodoItem>(&key)
        .query()
        .where_eq("category", "work")
        .where_eq("done", false)
        .where_gte("priority", 2_i64)
        .order_by_desc("priority")
        .then_by_asc("title")
        .to_vec()?;
    for item in &urgent_work {
        println!("  [P{}] {} — {}", item.priority, item.title, item.notes);
    }

    // 4. Dirty-field diffing: updating 1 field emits only 1 CRDT op.
    let mut updated = urgent_work[0].clone();
    updated.done = true;
    let diff = engine.save_entity(&updated, &key, t0 + 20)?;
    println!("Updated 1 field -> emitted {} op(s).", diff.emitted_ops);

    if let Ok(events) = change_log.lock() {
        println!("Observed {} change hook event(s).", events.len());
    }
    Ok(())
}
