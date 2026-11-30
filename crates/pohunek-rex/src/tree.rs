//! Walks the `spawned_by` links of the session list.

use crate::model::Session;

/// The root of `target`: the last session up the `spawned_by` chain.
///
/// A session whose spawner is absent from the list is a root, because Pohunek
/// lists it as one too: `top_level` counts a session whose spawner is missing
/// as top level (`docs/public-api.md`). The walk stops after `sessions.len()`
/// steps, so a link the daemon contradicts cannot loop.
pub fn root_of<'a>(sessions: &'a [Session], target: &'a Session) -> &'a Session {
    let mut current = target;
    for _ in 0..sessions.len() {
        let parent = current.spawned_by.as_ref().and_then(|spawned_by| {
            sessions
                .iter()
                .find(|session| session.id == spawned_by.session_id)
        });
        match parent {
            Some(parent) => current = parent,
            None => break,
        }
    }
    current
}
