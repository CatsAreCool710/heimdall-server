//! Which servers this one talks to: `federation.mode`, the allow and
//! block lists in the config file, the block file, and what the operator
//! allowed and blocked with the command line.

use std::collections::HashSet;
use std::path::Path;
use std::time::SystemTime;

use heimdall_proto::federation::federation_domain;

use crate::config::{FederationMode, FederationSection};
use crate::db::Db;

/// The lists as last read.
#[derive(Debug, Default)]
pub(crate) struct Policy {
    allowlist: bool,
    allow: HashSet<String>,
    block: HashSet<String>,
    /// Accounts on other servers the operator cut off, as addresses are
    /// compared.
    accounts: HashSet<String>,
    /// When the block file was last changed, as read.
    pub(crate) file_changed: Option<SystemTime>,
}

impl Policy {
    /// Whether this server talks to `domain`. A blocked domain never is,
    /// whatever else says.
    pub(crate) fn allows(&self, domain: &str) -> bool {
        !self.block.contains(domain) && (!self.allowlist || self.allow.contains(domain))
    }

    /// Whether `domain` is blocked, which nothing lifts but taking it
    /// off the list that blocks it.
    pub(crate) fn blocks(&self, domain: &str) -> bool {
        self.block.contains(domain)
    }

    /// Whether the operator cut off the account at `address`, given as
    /// addresses are compared.
    pub(crate) fn blocks_account(&self, address: &str) -> bool {
        self.accounts.contains(address)
    }
}

/// When the block file was last changed, if there is one.
pub(crate) fn file_changed(section: &FederationSection) -> Option<SystemTime> {
    let file = section.block_file.as_deref()?;
    std::fs::metadata(file).and_then(|m| m.modified()).ok()
}

/// The domains in a block file: one on each line, with empty lines and
/// lines starting with `#` skipped. A line that is not a domain is
/// skipped with a warning, so one typo does not unblock the rest.
pub fn read_block_file(file: &Path) -> std::io::Result<Vec<String>> {
    let text = std::fs::read_to_string(file)?;
    Ok(text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter_map(|line| match federation_domain(line) {
            Ok(domain) => Some(domain),
            Err(e) => {
                tracing::warn!(file = %file.display(), "skipping a line of the block file: {e}");
                None
            }
        })
        .collect())
}

/// Reads the lists: the config's, the block file's and the database's.
pub(crate) async fn load(db: &Db, section: &FederationSection) -> anyhow::Result<Policy> {
    let (allowed, blocked) = db.federation_policy().await?;
    let mut policy = Policy {
        allowlist: section.mode == FederationMode::Allowlist,
        allow: section.allow.iter().cloned().chain(allowed).collect(),
        block: section.block.iter().cloned().chain(blocked).collect(),
        accounts: db
            .federation_blocked_accounts()
            .await?
            .into_iter()
            .collect(),
        file_changed: file_changed(section),
    };
    if let Some(file) = &section.block_file {
        match read_block_file(file) {
            Ok(domains) => policy.block.extend(domains),
            // A block list that cannot be read must not open the server
            // to everyone on it without a word.
            Err(e) => tracing::error!(
                file = %file.display(),
                "the block file could not be read, so nothing in it is blocked: {e}"
            ),
        }
    }
    Ok(policy)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn blocks_win_and_an_allowlist_takes_only_what_it_lists() {
        let db = Db::open_in_memory().await.unwrap();
        let mut section = FederationSection {
            block: vec!["bad.example".into()],
            ..FederationSection::default()
        };
        let open = load(&db, &section).await.unwrap();
        assert!(open.allows("example.net"));
        assert!(!open.allows("bad.example"));

        db.set_federation_policy("example.net", true).await.unwrap();
        let open = load(&db, &section).await.unwrap();
        assert!(!open.allows("example.net"));
        assert!(
            db.clear_federation_policy("example.net", true)
                .await
                .unwrap()
        );
        assert!(
            !db.clear_federation_policy("example.net", true)
                .await
                .unwrap()
        );

        section.mode = FederationMode::Allowlist;
        section.allow = vec!["example.net".into(), "bad.example".into()];
        db.set_federation_policy("example.com", false)
            .await
            .unwrap();
        let listed = load(&db, &section).await.unwrap();
        assert!(listed.allows("example.net"));
        assert!(listed.allows("example.com"));
        assert!(!listed.allows("unlisted.test"));
        // Blocked in one list, allowed in another: blocked.
        assert!(!listed.allows("bad.example"));
    }

    #[tokio::test]
    async fn the_block_file_is_read_with_comments_and_bad_lines_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("blocked.txt");
        std::fs::write(
            &file,
            "# servers we do not talk to\n\nBad.Example\n  worse.example  \nnot a domain\n192.0.2.9\n",
        )
        .unwrap();
        assert_eq!(
            read_block_file(&file).unwrap(),
            ["bad.example", "worse.example"]
        );
        let db = Db::open_in_memory().await.unwrap();
        let section = FederationSection {
            block_file: Some(file.clone()),
            ..FederationSection::default()
        };
        let policy = load(&db, &section).await.unwrap();
        assert!(!policy.allows("worse.example"));
        assert!(policy.allows("example.net"));
        assert!(policy.file_changed.is_some());
        // A file that is gone blocks nothing, and says so in the log.
        std::fs::remove_file(&file).unwrap();
        assert!(load(&db, &section).await.unwrap().allows("worse.example"));
    }
}
