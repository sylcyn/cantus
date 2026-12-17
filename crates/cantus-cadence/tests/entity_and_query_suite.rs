//! Track A verification suite: `cantus_entity!`, dirty-field diffing, fluent LINQ-like
//! `TypedQuery`/`RecordQuery`, `UnitOfWork::save_changes()` atomicity over SQLite,
//! device-local $O(1)$ secondary indexes, and synchronous `on_change` hooks.

use std::sync::{Arc, Mutex};

use cantus_cadence::{
    BlindRelayHub, CadenceEngine, CadenceError, ChangeEvent, ChangeKind, ChangeSource, DeviceId,
    MemoryCadenceStore, OctaveId, OpusId, RecordId, SortDirection, cantus_entity,
};
use cantus_fermata::EpochKey;

#[derive(Debug, Clone, PartialEq, Eq)]
struct TodoItem {
    id: RecordId,
    title: String,
    category: String,
    done: bool,
    priority: i64,
    due_ms: Option<i64>,
    status: String,
    notes: String,
}

cantus_entity! {
    TodoItem, collection = "todos", id = id {
        title: String,
        category: String,
        done: bool,
        priority: i64,
        due_ms: Option<i64>,
        status: String [preserve_conflicts],
        notes: String [collab],
    }
}

fn id_n(n: u8) -> RecordId {
    RecordId::from_bytes([n; 16])
}

#[test]
fn dirty_field_diffing_prevents_concurrent_clobbering_across_devices() -> Result<(), CadenceError> {
    let opus = OpusId::DEFAULT;
    let octave = OctaveId::DEFAULT;
    let t0: u64 = 1_766_600_000_000;
    let key = EpochKey::generate(1)?;
    let relay = BlindRelayHub::new();

    let mut laptop = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([1; 16]),
        t0,
    );
    let mut phone = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([2; 16]),
        t0,
    );

    let mut item = TodoItem {
        id: id_n(1),
        title: "Prepare taxes".to_owned(),
        category: "finance".to_owned(),
        done: false,
        priority: 2,
        due_ms: Some(1_767_000_000_000),
        status: "open".to_owned(),
        notes: "Gather W-2 and receipts".to_owned(),
    };

    // Initial save emits 7 ops (all 7 populated fields).
    let s0 = laptop.save_entity(&item, &key, t0 + 10)?;
    assert_eq!(s0.emitted_ops, 7);
    assert_eq!(s0.affected_records, 1);

    // Saving identical entity again emits 0 ops (clean dirty-field tracking!).
    let s_noop = laptop.save_entity(&item, &key, t0 + 15)?;
    assert_eq!(s_noop.emitted_ops, 0);
    assert_eq!(s_noop.affected_records, 0);

    // Sync baseline to Phone.
    laptop.sync_with(&relay, "r", &key, t0 + 20)?;
    phone.sync_with(&relay, "r", &key, t0 + 30)?;

    // Laptop updates ONLY `title` -> emits 1 op.
    item.title = "Prepare 2026 taxes".to_owned();
    assert_eq!(laptop.save_entity(&item, &key, t0 + 40)?.emitted_ops, 1);

    // Phone offline updates ONLY `done` -> emits 1 op.
    let mut phone_item = phone
        .get_entity::<TodoItem>(id_n(1), &key)?
        .ok_or(CadenceError::NotFound)?;
    phone_item.done = true;
    assert_eq!(
        phone.save_entity(&phone_item, &key, t0 + 45)?.emitted_ops,
        1
    );

    // Sync both ways: BOTH edits merge cleanly with zero clobbering!
    laptop.sync_with(&relay, "r", &key, t0 + 50)?;
    phone.sync_with(&relay, "r", &key, t0 + 60)?;
    laptop.sync_with(&relay, "r", &key, t0 + 70)?;

    let merged_l = laptop
        .get_entity::<TodoItem>(id_n(1), &key)?
        .ok_or(CadenceError::NotFound)?;
    let merged_p = phone
        .get_entity::<TodoItem>(id_n(1), &key)?
        .ok_or(CadenceError::NotFound)?;
    assert_eq!(merged_l, merged_p);
    assert_eq!(merged_l.title, "Prepare 2026 taxes");
    assert!(merged_l.done);
    assert_eq!(merged_l.notes, "Gather W-2 and receipts");
    Ok(())
}

#[allow(clippy::too_many_lines)]
#[test]
fn linq_style_queries_sorting_pagination_and_soft_delete_filters() -> Result<(), CadenceError> {
    let opus = OpusId::DEFAULT;
    let octave = OctaveId::DEFAULT;
    let t0: u64 = 1_766_600_000_000;
    let key = EpochKey::generate(1)?;

    let mut engine = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([1; 16]),
        t0,
    );

    let items = [
        TodoItem {
            id: id_n(1),
            title: "Alpha Invoice".to_owned(),
            category: "work".to_owned(),
            done: false,
            priority: 3,
            due_ms: Some(100),
            status: "open".to_owned(),
            notes: "Urgent Q4 client bill".to_owned(),
        },
        TodoItem {
            id: id_n(2),
            title: "Beta Invoice".to_owned(),
            category: "work".to_owned(),
            done: false,
            priority: 3,
            due_ms: None,
            status: "open".to_owned(),
            notes: "Secondary invoice".to_owned(),
        },
        TodoItem {
            id: id_n(3),
            title: "Buy Milk".to_owned(),
            category: "home".to_owned(),
            done: false,
            priority: 1,
            due_ms: Some(200),
            status: "open".to_owned(),
            notes: "Organic whole milk".to_owned(),
        },
        TodoItem {
            id: id_n(4),
            title: "Archived Tax Doc".to_owned(),
            category: "finance".to_owned(),
            done: true,
            priority: 5,
            due_ms: Some(50),
            status: "closed".to_owned(),
            notes: "Done".to_owned(),
        },
    ];

    {
        let mut uow = engine.begin_unit_of_work(&key, t0 + 10);
        for item in &items {
            uow.save(item);
        }
        let summary = uow.save_changes()?;
        assert_eq!(summary.affected_records, 4);
    }

    // Soft-delete item #4 to verify global RecordFilter::Active hiding + overrides.
    engine
        .collection_mut::<TodoItem>(&key)
        .soft_delete(id_n(4), t0 + 20)?;

    let todos = engine.collection::<TodoItem>(&key);
    assert_eq!(todos.count_active()?, 3);
    assert!(todos.find(id_n(4))?.is_none());

    // Multi-key sort + where_eq + where_contains_ci + skip/take.
    let work_open = todos
        .query()
        .where_eq("done", false)
        .where_in("category", ["work", "finance"])
        .where_contains_ci("title", "invoice")
        .order_by_desc("priority")
        .then_by_asc("title")
        .to_vec()?;
    assert_eq!(work_open.len(), 2);
    assert_eq!(work_open[0].title, "Alpha Invoice");
    assert_eq!(work_open[1].title, "Beta Invoice");

    // Pagination + nullable checks + starts_with + entity closure.
    let no_due = todos
        .query()
        .where_is_null("due_ms")
        .single_or_default()?
        .ok_or(CadenceError::NotFound)?;
    assert_eq!(no_due.id, id_n(2));

    // single_or_default fails closed when >1 record matches.
    assert_eq!(
        todos
            .query()
            .where_eq("priority", 3_i64)
            .single_or_default(),
        Err(CadenceError::InvalidOperation)
    );

    let paged = todos
        .query()
        .where_is_not_null("due_ms")
        .where_gte("priority", 1_i64)
        .order_by_asc("title")
        .skip(1)
        .take(1)
        .to_vec()?;
    assert_eq!(paged.len(), 1);
    assert_eq!(paged[0].title, "Buy Milk");

    assert!(todos.query().where_starts_with("title", "Buy").any()?);
    assert_eq!(
        todos
            .query()
            .where_entity(|t| t.notes.contains("Q4"))
            .order_by_updated(SortDirection::Desc)
            .count()?,
        1
    );

    // Override global soft-delete filter (`include_trashed` / `only_trashed`).
    assert_eq!(todos.query().include_trashed().count()?, 4);
    let trashed = todos.query().only_trashed().single_or_default()?;
    assert_eq!(trashed.map(|t| t.id), Some(id_n(4)));
    Ok(())
}

#[test]
fn local_index_and_on_change_hooks_stay_synchronized_across_local_and_remote_sync()
-> Result<(), CadenceError> {
    let opus = OpusId::DEFAULT;
    let octave = OctaveId::DEFAULT;
    let t0: u64 = 1_766_600_000_000;
    let key = EpochKey::generate(1)?;
    let relay = BlindRelayHub::new();

    let mut a = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([1; 16]),
        t0,
    );
    let mut b = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([2; 16]),
        t0,
    );

    let events_b: Arc<Mutex<Vec<ChangeEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&events_b);
    let listener_id = b.on_change(move |ev| {
        if let Ok(mut guard) = sink.lock() {
            guard.push(ev.clone());
        }
    });

    // Index `category` and `done` on Engine B before remote sync arrives.
    assert_eq!(b.index_field("todos", "category", &key)?, 0);
    assert_eq!(b.index_field("todos", "done", &key)?, 0);

    let item = TodoItem {
        id: id_n(9),
        title: "Remote Task".to_owned(),
        category: "ops".to_owned(),
        done: false,
        priority: 4,
        due_ms: None,
        status: "open".to_owned(),
        notes: String::new(),
    };
    a.save_entity(&item, &key, t0 + 10)?;
    a.sync_with(&relay, "r", &key, t0 + 20)?;
    b.sync_with(&relay, "r", &key, t0 + 30)?;

    // Multi-field indexed intersection on Engine B finds the remotely synced record!
    let found = b
        .collection::<TodoItem>(&key)
        .query()
        .where_eq("category", "ops")
        .where_eq("done", false)
        .single_or_default()?
        .ok_or(CadenceError::NotFound)?;
    assert_eq!(found.title, "Remote Task");
    assert_eq!(
        b.collection::<TodoItem>(&key)
            .query()
            .where_eq("category", "nonexistent")
            .to_vec()?
            .len(),
        0
    );

    // Soft-delete removes from active index; restore re-adds it!
    b.collection_mut::<TodoItem>(&key)
        .soft_delete(id_n(9), t0 + 40)?;
    assert_eq!(
        b.collection::<TodoItem>(&key)
            .query()
            .where_eq("category", "ops")
            .to_vec()?
            .len(),
        0
    );
    b.collection_mut::<TodoItem>(&key)
        .restore_from_trash(id_n(9), t0 + 50)?;
    assert_eq!(
        b.collection::<TodoItem>(&key)
            .query()
            .where_eq("category", "ops")
            .count()?,
        1
    );

    // Check recorded change hook events (both RemoteSync and Local transitions).
    {
        let log = events_b
            .lock()
            .map_err(|_| CadenceError::Storage("lock poisoned".to_owned()))?;
        assert!(log.iter().any(|e| e.source == ChangeSource::RemoteSync));
        assert!(log.iter().any(|e| e.kind == ChangeKind::SoftDeleted));
        assert!(log.iter().any(|e| e.kind == ChangeKind::Restored));
    }

    assert!(b.remove_change_listener(listener_id));
    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_unit_of_work_commits_atomically_and_rolls_back_on_error() -> Result<(), CadenceError> {
    use cantus_cadence::SqliteCadenceStore;

    let opus = OpusId::DEFAULT;
    let octave = OctaveId::DEFAULT;
    let t0: u64 = 1_766_600_000_000;
    let key = EpochKey::generate(1)?;

    let store = SqliteCadenceStore::open_in_memory()?;
    let mut engine = CadenceEngine::new(store, opus, octave, DeviceId::from_bytes([1; 16]), t0);

    // 1. Dropped UnitOfWork without `save_changes()` performs zero writes.
    let item1 = TodoItem {
        id: id_n(11),
        title: "Uncommitted".to_owned(),
        category: "work".to_owned(),
        done: false,
        priority: 1,
        due_ms: None,
        status: "open".to_owned(),
        notes: String::new(),
    };
    {
        let mut uow = engine.begin_unit_of_work(&key, t0 + 10);
        uow.save(&item1);
        assert_eq!(uow.pending_count(), 1);
    }
    assert_eq!(engine.collection::<TodoItem>(&key).count_active()?, 0);

    // 2. Atomic batch commit writes multiple records + shreds in one SQLite transaction.
    let item2 = TodoItem {
        id: id_n(12),
        title: "Committed".to_owned(),
        category: "work".to_owned(),
        done: false,
        priority: 2,
        due_ms: Some(500),
        status: "open".to_owned(),
        notes: "Persisted in SQLite".to_owned(),
    };
    {
        let mut uow = engine.begin_unit_of_work(&key, t0 + 20);
        uow.save(&item1)
            .save(&item2)
            .shred_entity::<TodoItem>(id_n(11));
        let summary = uow.save_changes()?;
        assert_eq!(summary.affected_records, 2);
    }
    assert_eq!(engine.collection::<TodoItem>(&key).count_active()?, 1);

    // Backfill SQLite index -> immediately hits item2 in O(1).
    assert_eq!(engine.index_field("todos", "category", &key)?, 1);
    assert_eq!(
        engine
            .collection::<TodoItem>(&key)
            .query()
            .where_eq("category", "work")
            .count()?,
        1
    );

    // 3. Mid-batch failure (saving onto shredded id_n(11)) rolls back item3 completely!
    let item3 = TodoItem {
        id: id_n(13),
        title: "Must Roll Back".to_owned(),
        category: "work".to_owned(),
        done: false,
        priority: 9,
        due_ms: None,
        status: "open".to_owned(),
        notes: String::new(),
    };
    let mut failing_uow = engine.begin_unit_of_work(&key, t0 + 30);
    failing_uow.save(&item3).save(&item1);
    assert_eq!(
        failing_uow.save_changes(),
        Err(CadenceError::RecordShredded)
    );
    assert!(engine.get_entity::<TodoItem>(id_n(13), &key)?.is_none());
    Ok(())
}

#[derive(Debug, Clone, PartialEq)]
struct ExpenseRecord {
    id: RecordId,
    project_id: RecordId,
    owner: cantus_core::UserId,
    label: String,
    amount: f64,
    recorded_ms: u64,
    tags: Vec<String>,
}

cantus_entity! {
    ExpenseRecord, collection = "expenses", id = id {
        project_id: RecordId,
        owner: cantus_core::UserId,
        label: String,
        amount: f64,
        recorded_ms: u64,
        tags: Vec<String>,
    }
}

#[allow(clippy::too_many_lines)]
#[test]
fn extended_entity_types_full_linq_operators_fluent_uow_and_empty_trash() -> Result<(), CadenceError>
{
    use cantus_cadence::ArchiveExportOptions;
    use cantus_core::UserId;

    let opus = OpusId::DEFAULT;
    let octave = OctaveId::DEFAULT;
    let dev = DeviceId::from_bytes([0x77; 16]);
    let key = EpochKey::generate(1)?;
    let t0 = 1_767_100_000_000_u64;

    let proj_a = id_n(100);
    let proj_b = id_n(200);
    let alice = UserId::from_bytes([0xaa; 16]);

    let mut engine = CadenceEngine::new(MemoryCadenceStore::new(), opus, octave, dev, t0);
    engine.index_field("expenses", "project_id", &key)?;
    engine.index_full_text("expenses", &["label", "tags"], &key)?;

    let e1 = ExpenseRecord {
        id: id_n(1),
        project_id: proj_a,
        owner: alice,
        label: "Server hosting.pdf".to_owned(),
        amount: 49.50,
        recorded_ms: t0 + 10,
        tags: vec!["infra".to_owned(), "monthly".to_owned()],
    };
    let e2 = ExpenseRecord {
        id: id_n(2),
        project_id: proj_a,
        owner: alice,
        label: "Domain renewal.pdf".to_owned(),
        amount: 14.00,
        recorded_ms: t0 + 20,
        tags: vec!["infra".to_owned(), "annual".to_owned()],
    };
    let e3 = ExpenseRecord {
        id: id_n(3),
        project_id: proj_b,
        owner: alice,
        label: "Office desk.png".to_owned(),
        amount: 320.00,
        recorded_ms: t0 + 30,
        tags: vec!["hardware".to_owned()],
    };
    let e4 = ExpenseRecord {
        id: id_n(4),
        project_id: proj_b,
        owner: alice,
        label: "Old draft.tmp".to_owned(),
        amount: 5.00,
        recorded_ms: t0 + 40,
        tags: vec!["temp".to_owned()],
    };

    // Single-expression fluent UnitOfWork chaining (no `let mut uow` boilerplate required!).
    let saved = engine
        .begin_unit_of_work(&key, t0 + 50)
        .save(&e1)
        .save(&e2)
        .save(&e3)
        .save(&e4)
        .save_changes()?;
    assert_eq!(saved.affected_records, 4);

    // Full LINQ operator suite: where_eq on RecordId (O(1) indexed), where_between on f64,
    // where_ends_with, where_not_in, where_contains on Vec<String> tags, select, group_by,
    // distinct_by, all, last_or_default, min_by_key, max_by_key, and Page<T>!
    let col = engine.collection::<ExpenseRecord>(&key);
    assert_eq!(col.query().where_eq("project_id", proj_a).count()?, 2);
    assert_eq!(
        col.query()
            .where_between("amount", 10.0_f64, 100.0_f64)
            .count()?,
        2
    );
    assert_eq!(col.query().where_ends_with("label", ".pdf").count()?, 2);
    assert_eq!(col.query().where_not_in("project_id", [proj_b]).count()?, 2);
    assert_eq!(col.query().where_contains("tags", "infra").count()?, 2);

    // Tag full-text search works seamlessly via LocalSearchIndex!
    let hits = col.search("hardware", cantus_cadence::SearchMode::MatchAll, 5)?;
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].0.id, id_n(3));

    let labels: Vec<String> = col.query().order_by_asc("amount").select(|e| e.label)?;
    assert_eq!(
        labels,
        vec![
            "Old draft.tmp",
            "Domain renewal.pdf",
            "Server hosting.pdf",
            "Office desk.png"
        ]
    );

    let grouped = col.query().group_by(|e| e.project_id)?;
    assert_eq!(grouped[&proj_a].len(), 2);
    assert_eq!(grouped[&proj_b].len(), 2);

    let distinct = col
        .query()
        .order_by_asc("amount")
        .distinct_by(|e| e.project_id)?;
    assert_eq!(distinct.len(), 2);
    assert!(col.query().all(|e| e.owner == alice)?);
    assert_eq!(
        col.query()
            .order_by_asc("amount")
            .last_or_default()?
            .map(|e| e.id),
        Some(id_n(3))
    );
    assert_eq!(
        col.query().min_by_key(|e| e.recorded_ms)?.map(|e| e.id),
        Some(id_n(1))
    );
    assert_eq!(
        col.query().max_by_key(|e| e.recorded_ms)?.map(|e| e.id),
        Some(id_n(4))
    );

    let p1 = col.query().order_by_asc("amount").page(1, 2)?;
    assert_eq!(p1.total_count, 4);
    assert_eq!(p1.total_pages, 2);
    assert!(p1.has_next);
    assert!(!p1.has_prev);
    assert_eq!(p1.items.len(), 2);

    let p2 = col.query().order_by_asc("amount").page(2, 2)?;
    assert!(!p2.has_next);
    assert!(p2.has_prev);
    assert_eq!(p2.items.len(), 2);

    // JSON export renders Vec<String> as JSON array and f64 as JSON number, and fluent
    // ArchiveExportOptions presets build cleanly.
    let json = engine.export_octave_json(&key, cantus_cadence::RecordFilter::Active, t0 + 60)?;
    assert!(json.contains("[\"infra\",\"monthly\"]"));
    assert!(json.contains("49.5"));
    let _opts = ArchiveExportOptions::compact_snapshot().include_blobs(false);

    // TypedCollectionMut parity + empty_trash(older_than_ms)
    {
        let mut mut_col = engine.collection_mut::<ExpenseRecord>(&key);
        assert_eq!(mut_col.count_active()?, 4);
        mut_col.soft_delete(id_n(4), t0 + 100)?;
        mut_col.soft_delete(id_n(2), t0 + 500)?;
        assert_eq!(mut_col.count_active()?, 2);
        assert!(
            mut_col
                .find_with_filter(id_n(4), cantus_cadence::RecordFilter::Trashed)?
                .is_some()
        );
    }

    // Empty trash items older than t0 + 200 -> shreds ONLY id_n(4), keeping newer id_n(2) in Trash!
    let purged = engine.empty_trash(Some("expenses"), Some(t0 + 200), &key, t0 + 600)?;
    assert_eq!(purged, 1);
    assert!(
        engine
            .get_record(id_n(4), &key)?
            .is_some_and(|r| r.is_shredded())
    );
    assert!(
        engine
            .get_record(id_n(2), &key)?
            .is_some_and(|r| r.is_trashed())
    );
    Ok(())
}
