//! The `spawned_by` forest: the roots, and the sessions under each one.
//!
//! The order is the one the tree picker shows: a root, then its children oldest
//! first, and each child's own subtree before its next sibling.

use std::collections::{HashMap, HashSet};

use crate::model::Session;

/// One session of the forest, with the walk that reached it.
#[derive(Debug, Clone)]
pub struct Node<'a> {
    pub session: &'a Session,
    /// Distance from the root; a root is 0.
    pub depth: usize,
    /// The root first, then every session down to the parent; empty for a root.
    pub ancestors: Vec<&'a Session>,
}

impl<'a> Node<'a> {
    /// The root this session hangs under, or the session itself.
    pub fn root(&self) -> &'a Session {
        self.ancestors.first().copied().unwrap_or(self.session)
    }

    /// The session this one hangs under, or nothing for a root.
    pub fn parent(&self) -> Option<&'a Session> {
        self.ancestors.last().copied()
    }
}

/// The sessions as a depth-first forest.
///
/// A session is a root when it has no `spawned_by`, or when the session it names
/// is not in the list; Pohunek counts those as top level too
/// (`docs/public-api.md:81-83`). A visited set makes every session appear once,
/// so a malformed `spawned_by` loop cannot recurse, and a loop no root reaches
/// is then shown at top level rather than dropped.
pub fn forest(sessions: &[Session]) -> Vec<Node<'_>> {
    let by_id: HashMap<&str, &Session> = sessions
        .iter()
        .map(|session| (session.id.as_str(), session))
        .collect();

    let mut children: HashMap<&str, Vec<&Session>> = HashMap::new();
    let mut roots: Vec<&Session> = Vec::new();
    for session in sessions {
        let parent = session
            .spawned_by
            .as_ref()
            .and_then(|spawned_by| by_id.get(spawned_by.session_id.as_str()))
            .filter(|parent| parent.id != session.id);
        match parent {
            Some(parent) => children
                .entry(parent.id.as_str())
                .or_default()
                .push(session),
            None => roots.push(session),
        }
    }
    for list in children.values_mut() {
        list.sort_by(|a, b| {
            a.created_at
                .cmp(&b.created_at)
                .then_with(|| a.id.cmp(&b.id))
        });
    }
    roots.sort_by(|a, b| {
        a.created_at
            .cmp(&b.created_at)
            .then_with(|| a.id.cmp(&b.id))
    });

    let mut nodes = Vec::with_capacity(sessions.len());
    let mut visited: HashSet<&str> = HashSet::new();
    let mut pending: Vec<(&Session, usize, Vec<&Session>)> = roots
        .iter()
        .rev()
        .map(|root| (*root, 0, Vec::new()))
        .collect();
    let mut cursor = 0;
    loop {
        while let Some((session, depth, ancestors)) = pending.pop() {
            if !visited.insert(session.id.as_str()) {
                continue;
            }
            nodes.push(Node {
                session,
                depth,
                ancestors: ancestors.clone(),
            });
            let mut chain = ancestors;
            chain.push(session);
            let empty: &[&Session] = &[];
            let list = children
                .get(session.id.as_str())
                .map(Vec::as_slice)
                .unwrap_or(empty);
            for child in list.iter().rev() {
                pending.push((child, depth + 1, chain.clone()));
            }
        }

        // Every root and its subtree is done; a session no root reached sits in
        // a loop, and it starts a row of its own here.
        while cursor < sessions.len() && visited.contains(sessions[cursor].id.as_str()) {
            cursor += 1;
        }
        if cursor == sessions.len() {
            break;
        }
        let session = &sessions[cursor];
        cursor += 1;
        pending.push((session, 0, Vec::new()));
    }
    nodes
}

/// The session `session_id` names, with the walk that reached it.
pub fn node_of<'a>(nodes: &'a [Node<'a>], session_id: &str) -> Option<&'a Node<'a>> {
    nodes.iter().find(|node| node.session.id == session_id)
}

/// The root of `session_id`, or nothing when the forest has no such session.
pub fn root_of<'a>(nodes: &'a [Node<'a>], session_id: &str) -> Option<&'a Session> {
    node_of(nodes, session_id).map(Node::root)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(id: &str, spawner: Option<&str>, created_at: &str) -> Session {
        let mut value = serde_json::json!({
            "id": id,
            "agent": "shell",
            "state": "running",
            "created_at": created_at,
        });
        if let Some(spawner) = spawner {
            value["spawned_by"] = serde_json::json!({ "session_id": spawner });
        }
        serde_json::from_value(value).expect("session fixture parses")
    }

    fn shape(nodes: &[Node<'_>]) -> Vec<(String, usize)> {
        nodes
            .iter()
            .map(|node| (node.session.id.clone(), node.depth))
            .collect()
    }

    #[test]
    fn an_orphan_is_a_root_and_children_follow_their_parent_oldest_first() {
        let sessions = vec![
            session("s-second", Some("s-root"), "2026-01-02T00:00:02Z"),
            session("s-grandchild", Some("s-child"), "2026-01-02T00:00:03Z"),
            session("s-root", None, "2026-01-01T00:00:00Z"),
            session("s-child", Some("s-root"), "2026-01-02T00:00:01Z"),
            session("s-orphan", Some("s-gone"), "2026-01-03T00:00:00Z"),
        ];

        let nodes = forest(&sessions);

        assert_eq!(
            shape(&nodes),
            [
                ("s-root".to_string(), 0),
                ("s-child".to_string(), 1),
                ("s-grandchild".to_string(), 2),
                ("s-second".to_string(), 1),
                ("s-orphan".to_string(), 0),
            ]
        );
        // The spawner of the orphan is not in the list, so it is a root.
        let orphan = &nodes[4];
        assert!(orphan.ancestors.is_empty());
        assert_eq!(orphan.root().id, "s-orphan");
        // A grandchild's ancestors run from the root down to its parent.
        let grandchild = &nodes[2];
        assert_eq!(
            grandchild
                .ancestors
                .iter()
                .map(|session| session.id.as_str())
                .collect::<Vec<_>>(),
            ["s-root", "s-child"]
        );
        assert_eq!(
            grandchild.parent().map(|session| session.id.as_str()),
            Some("s-child")
        );
        assert_eq!(
            root_of(&nodes, "s-grandchild").map(|s| s.id.as_str()),
            Some("s-root")
        );
    }

    #[test]
    fn a_two_session_cycle_terminates() {
        let sessions = vec![
            session("s-a", Some("s-b"), "2026-01-01T00:00:00Z"),
            session("s-b", Some("s-a"), "2026-01-01T00:00:01Z"),
        ];

        let nodes = forest(&sessions);

        // Neither is a root by the rule, so one of them starts a row and the
        // walk stops instead of following the loop.
        assert_eq!(
            shape(&nodes),
            [("s-a".to_string(), 0), ("s-b".to_string(), 1)]
        );
        assert_eq!(nodes.len(), 2);
    }
}
