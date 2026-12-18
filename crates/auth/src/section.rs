//! A section of the `/tokens` page supplied by the server, such as vault
//! maintenance. The auth crate renders it and escapes everything in it; the
//! implementor returns plain text only.

use crate::VaultCredentials;

/// One extra section on the `/tokens` page, shown to a signed-in session.
// async-trait marks the boxed future #[must_use], which it already is.
#[allow(clippy::double_must_use)]
#[async_trait::async_trait]
pub trait TokensSection: Send + Sync + 'static {
    /// The section's heading.
    fn title(&self) -> String;

    /// What to show for this login. Should return quickly: when the data
    /// isn't ready, say so in `status` and list nothing.
    async fn view(&self, creds: &VaultCredentials) -> SectionView;

    /// Runs `action` on `target`. `action` is one of the names `view`
    /// offered, as the browser sent it back; the implementor checks it.
    async fn act(&self, creds: &VaultCredentials, action: &str, target: Target<'_>) -> ActResult;
}

/// What an action was sent for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target<'a> {
    /// One item, by the id the view gave it.
    Item(&'a str),
    /// The section as a whole. `confirmed` is whether the form's
    /// confirmation box was ticked; the implementor decides whether the
    /// action needs it. `carried` is the action's
    /// [`SectionAction::carries`] as the browser sent it back.
    Section { confirmed: bool, carried: Option<&'a str> },
}

#[derive(Clone, Debug, Default)]
pub struct SectionView {
    /// Paragraphs about the section as a whole.
    pub status: Vec<String>,
    /// Column headings for the item table.
    pub columns: Vec<String>,
    pub items: Vec<SectionItem>,
    /// Buttons on every item that isn't blocked.
    pub item_actions: Vec<ItemAction>,
    /// Buttons for the section as a whole, below the table.
    pub actions: Vec<SectionAction>,
    /// The vault refused the session's login: the session is ended.
    pub login_rejected: bool,
}

#[derive(Clone, Debug)]
pub struct SectionItem {
    /// Sent back to [`TokensSection::act`]; shown nowhere. Kept to
    /// characters a form carries unchanged (no line breaks or NUL).
    pub id: String,
    /// One text per column.
    pub cells: Vec<String>,
    /// Shown instead of the item's buttons when no action may run on it.
    pub blocked: Option<String>,
}

#[derive(Clone, Debug)]
pub struct ItemAction {
    /// Sent back to [`TokensSection::act`].
    pub name: String,
    pub label: String,
}

#[derive(Clone, Debug)]
pub struct SectionAction {
    /// Sent back to [`TokensSection::act`].
    pub name: String,
    pub label: String,
    /// When set, the form carries a checkbox with this text, and
    /// [`Target::Section`] says whether it was ticked.
    pub confirm: Option<String>,
    /// Sent back with the action, e.g. the items the page showed, so the
    /// action can keep to them. Up to [`MAX_CARRIED_LEN`] bytes.
    pub carries: Option<String>,
}

/// Longest [`SectionAction::carries`] the page accepts back.
pub const MAX_CARRIED_LEN: usize = 512 * 1024;

/// What an action did.
#[derive(Clone, Debug, Default)]
pub struct ActResult {
    /// Shown once, on the next view of the page.
    pub outcomes: Vec<ItemOutcome>,
    /// The vault refused the session's login: the session is ended.
    pub login_rejected: bool,
}

/// The result of an action on one item.
#[derive(Clone, Debug)]
pub struct ItemOutcome {
    /// What the outcome is about, e.g. a note path; shown as text.
    pub item: String,
    pub text: String,
    pub ok: bool,
}
