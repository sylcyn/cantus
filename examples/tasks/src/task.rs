use cantus::{RecordId, cantus_entity};

pub(crate) struct Task {
    pub(crate) id: RecordId,
    pub(crate) name: String,
    pub(crate) description: String,
    pub(crate) done: bool,
    pub(crate) priority: i64,
    pub(crate) due: Option<String>,
}

cantus_entity! {
    Task, collection = "tasks", id = id {
        name: String,
        description: String [collab],
        done: bool,
        priority: i64,
        due: Option<String>,
    }
}
