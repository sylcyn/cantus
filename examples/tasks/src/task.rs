use cantus::{RecordId, cantus_entity};

pub(crate) struct Task {
    pub(crate) id: RecordId,
    pub(crate) title: String,
    pub(crate) description: String,
    pub(crate) done: bool,
    pub(crate) priority: i64,
    pub(crate) due: Option<String>,
}

cantus_entity! {
    Task, collection = "tasks", id = id {
        title: String,
        description: String [collab],
        done: bool,
        priority: i64,
        due: Option<String>,
    }
}

impl Task {
    pub(crate) fn schema() -> Result<cantus::EntitySchema, cantus::Error> {
        Ok(cantus::EntitySchema::for_type::<Self>(2)
            .field("title")
            .stored_as("name")
            .field("done")
            .default_if_missing(false)
            .optional("due")
            .finish()?)
    }
}
