//! Tolerant structs for the payloads `pohunek --json` prints.
//!
//! Only the fields this crate reads are declared. Enum-like values such as
//! `state` and `activity` stay strings, so a daemon that adds a new value never
//! makes a payload fail to parse.

use serde::Deserialize;

/// Characters of a Pohunek id used in Rex labels: `s-` and the 10 ULID
/// characters that carry the millisecond timestamp.
pub const SHORT_ID_CHARS: usize = 12;

/// One entry of `pohunek host inspect local --json` under `runtimes`.
///
/// CLI 0.45.0 prints `agent`, `agent_base`, `available`, `path`, `version` and
/// `supported`, and no `display_name` or `audience`, so both stay optional.
#[derive(Debug, Clone, Deserialize)]
pub struct Runtime {
    pub agent: String,
    #[serde(default)]
    pub available: bool,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub audience: Option<String>,
}

/// One entry of `pohunek project list --json`; CLI 0.45.0 names a project with
/// `id` and `label`.
#[derive(Debug, Clone, Deserialize)]
pub struct Project {
    pub id: String,
    #[serde(default)]
    pub label: String,
}

/// The spawner link of a child session.
#[derive(Debug, Clone, Deserialize)]
pub struct SpawnedBy {
    pub session_id: String,
}

/// One entry of `pohunek session list --json`, which is `SessionInfo` in
/// Pohunek's `docs/public-api.md`.
#[derive(Debug, Clone, Deserialize)]
pub struct Session {
    pub id: String,
    /// The owner's display name; absent when the session has none.
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub agent: String,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub activity: Option<String>,
    #[serde(default)]
    pub blocked_kind: Option<String>,
    #[serde(default)]
    pub project_label: Option<String>,
    #[serde(default)]
    pub branch: Option<String>,
    #[serde(default)]
    pub spawned_by: Option<SpawnedBy>,
    /// Kept with the rest of the payload: the tree view of A3 reads it.
    #[allow(dead_code)]
    #[serde(default)]
    pub children: Option<u32>,
    /// Kept with the rest of the payload: nothing in A1 orders by it.
    #[allow(dead_code)]
    #[serde(default)]
    pub created_at: String,
    /// RFC 3339, so two values compare lexically in time order.
    #[serde(default)]
    pub updated_at: String,
}

impl Session {
    /// The name the owner gave the session, otherwise the agent.
    pub fn display_name(&self) -> String {
        match self.name.as_deref() {
            Some(name) if !name.trim().is_empty() => name.to_string(),
            _ => self.agent.clone(),
        }
    }

    /// The first [`SHORT_ID_CHARS`] characters of the id, or the whole id when
    /// it is shorter.
    pub fn short_id(&self) -> &str {
        short_id(&self.id)
    }
}

/// The first [`SHORT_ID_CHARS`] characters of a Pohunek id, or the whole id when
/// it is shorter.
pub fn short_id(id: &str) -> &str {
    let end = id
        .char_indices()
        .nth(SHORT_ID_CHARS)
        .map(|(index, _)| index)
        .unwrap_or(id.len());
    &id[..end]
}
