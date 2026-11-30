//! Maps Pohunek sessions to the items a Rex picker shows.

use serde::Serialize;

use crate::model::{Project, Runtime, Session};
use crate::tree::Node;

/// The most items a Rex picker accepts.
pub const PICKER_ITEM_LIMIT: usize = 2000;

/// The project picker id that means "no project".
pub const NO_PROJECT: &str = "-";

/// One `rex.ui.pick` item, with the field names Rex reads.
#[derive(Debug, Clone, Serialize)]
pub struct PickItem {
    pub id: String,
    pub title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subtitle: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub icon: &'static str,
}

/// The picker title. Items past [`PICKER_ITEM_LIMIT`] cannot be listed, so
/// their count is carried here.
fn picker_title(kind: &str, total: usize, shown: usize) -> String {
    let dropped = total.saturating_sub(shown);
    if dropped == 0 {
        format!("Pohunek {kind} ({total})")
    } else {
        format!("Pohunek {kind} ({total}, {dropped} not shown)")
    }
}

/// Cuts `items` to what a picker accepts and returns the title to show with
/// them, naming whatever was left out.
pub fn capped(kind: &str, mut items: Vec<PickItem>) -> (String, Vec<PickItem>) {
    let total = items.len();
    items.truncate(PICKER_ITEM_LIMIT);
    (picker_title(kind, total, items.len()), items)
}

/// The blocked session the picker would show first: the newest one, because
/// blocked sessions sort first and newest first inside the group.
pub fn first_blocked(sessions: &[Session]) -> Option<&Session> {
    sessions
        .iter()
        .filter(|session| session.activity.as_deref() == Some("blocked"))
        .max_by(|a, b| a.updated_at.cmp(&b.updated_at))
}

/// The sessions as picker items: blocked first, then working, then idle, then
/// the rest, and newest first inside each group.
pub fn session_items(sessions: &[Session]) -> Vec<PickItem> {
    let mut ordered: Vec<&Session> = sessions.iter().collect();
    ordered.sort_by(|a, b| {
        rank(a)
            .cmp(&rank(b))
            .then_with(|| b.updated_at.cmp(&a.updated_at))
    });
    ordered.into_iter().map(item).collect()
}

/// The runtimes an agent can start: only those the host reports available.
pub fn runtime_items(runtimes: &[Runtime]) -> Vec<PickItem> {
    runtimes
        .iter()
        .filter(|runtime| runtime.available)
        .map(|runtime| PickItem {
            id: runtime.agent.clone(),
            title: runtime
                .display_name
                .clone()
                .unwrap_or_else(|| runtime.agent.clone()),
            subtitle: None,
            detail: runtime.audience.clone(),
            icon: "code",
        })
        .collect()
}

/// The projects, behind the entry that starts a session without one.
pub fn project_items(projects: &[Project]) -> Vec<PickItem> {
    let mut items = vec![PickItem {
        id: NO_PROJECT.to_string(),
        title: "No project".to_string(),
        subtitle: None,
        detail: None,
        icon: "folder",
    }];
    items.extend(projects.iter().map(|project| PickItem {
        id: project.id.clone(),
        title: project.label.clone(),
        subtitle: None,
        detail: None,
        icon: "folder",
    }));
    items
}

/// The sessions as a tree: a child is indented two spaces per level and marked
/// with a `›`, and a row names how many sessions hang under it.
pub fn tree_items(nodes: &[Node<'_>]) -> Vec<PickItem> {
    nodes.iter().map(tree_item).collect()
}

/// The sort group of a session; an absent or unknown activity sorts last.
fn rank(session: &Session) -> u8 {
    match session.activity.as_deref() {
        Some("blocked") => 0,
        Some("working") => 1,
        Some("idle") => 2,
        _ => 3,
    }
}

fn item(session: &Session) -> PickItem {
    PickItem {
        id: session.id.clone(),
        title: session.display_name(),
        subtitle: Some(format!(
            "{} · {} · {}",
            or_dash(&session.agent),
            or_dash(session.project_label.as_deref().unwrap_or_default()),
            or_dash(session.branch.as_deref().unwrap_or_default()),
        )),
        detail: detail(session),
        icon: "terminal",
    }
}

fn tree_item(node: &Node<'_>) -> PickItem {
    let mut item = item(node.session);
    let marker = if node.depth > 0 { "› " } else { "" };
    item.title = format!(
        "{}{}{}",
        "  ".repeat(node.depth),
        marker,
        node.session.display_name()
    );
    if let Some(children) = node.session.children.filter(|count| *count > 0) {
        if let Some(subtitle) = item.subtitle.as_mut() {
            subtitle.push_str(&format!(" · children: {children}"));
        }
    }
    item
}

/// The end of the row: the activity, why it is blocked, or the state when the
/// session reports no activity.
fn detail(session: &Session) -> Option<String> {
    match session.activity.as_deref() {
        Some("blocked") => Some(match session.blocked_kind.as_deref() {
            Some(kind) => format!("blocked:{kind}"),
            None => "blocked".to_string(),
        }),
        Some(activity) => Some(activity.to_string()),
        None => match session.state.as_str() {
            "" => None,
            state => Some(state.to_string()),
        },
    }
}

fn or_dash(value: &str) -> &str {
    if value.is_empty() {
        "-"
    } else {
        value
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(id: &str, activity: &str, updated_at: &str) -> Session {
        serde_json::from_value(serde_json::json!({
            "id": id,
            "agent": "shell",
            "state": "running",
            "activity": activity,
            "updated_at": updated_at,
        }))
        .expect("session fixture parses")
    }

    #[test]
    fn blocked_sorts_first_and_ties_sort_newest_first() {
        let sessions = [
            session("s-idle", "idle", "2026-01-03T00:00:00Z"),
            session("s-working-old", "working", "2026-01-01T00:00:00Z"),
            session("s-blocked", "blocked", "2026-01-01T00:00:01Z"),
            session("s-working-new", "working", "2026-01-02T00:00:00Z"),
        ];
        let items = session_items(&sessions);
        let ids: Vec<&str> = items.iter().map(|item| item.id.as_str()).collect();
        assert_eq!(
            ids,
            ["s-blocked", "s-working-new", "s-working-old", "s-idle"]
        );
    }
}
