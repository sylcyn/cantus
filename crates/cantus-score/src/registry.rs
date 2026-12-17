//! Process-wide ambient & multi-identity [`ScoreRegistry`] mirroring Serilog's `Log.Logger`
//! and `.NET`'s named `ILoggerFactory` without sacrificing clean Dependency Injection in tests.

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock, RwLock};

use crate::domain::{AuditEvent, SignedAuditEntry};
use crate::error::ScoreError;
use crate::logger::ScoreLogger;

#[derive(Default)]
struct RegistryState {
    default: Option<Arc<ScoreLogger>>,
    named: BTreeMap<String, Arc<ScoreLogger>>,
}

static REGISTRY: OnceLock<RwLock<RegistryState>> = OnceLock::new();

fn registry() -> &'static RwLock<RegistryState> {
    REGISTRY.get_or_init(|| RwLock::new(RegistryState::default()))
}

/// Process-wide thread-safe registry holding an optional default [`ScoreLogger`] plus any number
/// of named loggers with independent identities, encryption keys, sinks, and retention policies.
pub struct ScoreRegistry;

impl ScoreRegistry {
    /// Installs `logger` as the process-wide default audit logger (mirroring `Log.Logger = ...`).
    pub fn set_default(logger: Arc<ScoreLogger>) -> Result<(), ScoreError> {
        let mut guard = registry()
            .write()
            .map_err(|_| ScoreError::Storage("score registry lock poisoned".to_owned()))?;
        guard.default = Some(logger);
        Ok(())
    }

    /// Removes the process-wide default audit logger.
    pub fn clear_default() -> Result<(), ScoreError> {
        let mut guard = registry()
            .write()
            .map_err(|_| ScoreError::Storage("score registry lock poisoned".to_owned()))?;
        guard.default = None;
        Ok(())
    }

    /// Returns a cloned `Arc` handle to the default audit logger, if registered.
    pub fn default_logger() -> Option<Arc<ScoreLogger>> {
        registry().read().ok().and_then(|g| g.default.clone())
    }

    /// Registers a named [`ScoreLogger`] under `name` (e.g., `"security"`, `"billing"`, `"home"`).
    pub fn register(name: impl Into<String>, logger: Arc<ScoreLogger>) -> Result<(), ScoreError> {
        let mut guard = registry()
            .write()
            .map_err(|_| ScoreError::Storage("score registry lock poisoned".to_owned()))?;
        guard.named.insert(name.into(), logger);
        Ok(())
    }

    /// Retrieves a previously registered named [`ScoreLogger`].
    pub fn get(name: &str) -> Option<Arc<ScoreLogger>> {
        registry()
            .read()
            .ok()
            .and_then(|g| g.named.get(name).cloned())
    }

    /// Unregisters the named logger `name`, returning `true` if one existed.
    pub fn unregister(name: &str) -> Result<bool, ScoreError> {
        let mut guard = registry()
            .write()
            .map_err(|_| ScoreError::Storage("score registry lock poisoned".to_owned()))?;
        Ok(guard.named.remove(name).is_some())
    }

    /// Lists all currently registered named logger identifiers in deterministic order.
    pub fn names() -> Vec<String> {
        registry()
            .read()
            .map_or_default(|g| g.named.keys().cloned().collect())
    }

    /// Logs `event` to the default process-wide logger (fails if none is registered).
    pub fn log_default(
        event: &AuditEvent,
        now_ms: u64,
    ) -> Result<Option<SignedAuditEntry>, ScoreError> {
        let logger = Self::default_logger().ok_or_else(|| {
            ScoreError::Config("no default ScoreLogger registered in ScoreRegistry".to_owned())
        })?;
        logger.log(event, now_ms)
    }

    /// Logs `event` to the named logger `name` (fails if `name` is not registered).
    pub fn log_named(
        name: &str,
        event: &AuditEvent,
        now_ms: u64,
    ) -> Result<Option<SignedAuditEntry>, ScoreError> {
        let logger = Self::get(name).ok_or_else(|| {
            ScoreError::Config(format!("no ScoreLogger registered under name '{name}'"))
        })?;
        logger.log(event, now_ms)
    }

    /// Flushes async sinks on the default logger and every registered named logger.
    pub fn flush_all() -> Result<(), ScoreError> {
        let loggers = {
            let guard = registry()
                .read()
                .map_err(|_| ScoreError::Storage("score registry lock poisoned".to_owned()))?;
            let mut list: Vec<Arc<ScoreLogger>> = guard.named.values().cloned().collect();
            if let Some(ref def) = guard.default {
                list.push(Arc::clone(def));
            }
            list
        };
        for logger in loggers {
            logger.flush()?;
        }
        Ok(())
    }

    /// Flushes and cleanly shuts down all registered loggers and clears the registry
    /// (mirroring Serilog's process-wide `Log.CloseAndFlush()`).
    pub fn close_and_flush_all() -> Result<(), ScoreError> {
        let loggers = {
            let mut guard = registry()
                .write()
                .map_err(|_| ScoreError::Storage("score registry lock poisoned".to_owned()))?;
            let mut list: Vec<Arc<ScoreLogger>> = guard.named.values().cloned().collect();
            guard.named.clear();
            if let Some(def) = guard.default.take() {
                list.push(def);
            }
            list
        };
        for logger in loggers {
            logger.close_and_flush()?;
        }
        Ok(())
    }
}
