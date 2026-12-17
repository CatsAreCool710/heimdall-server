//! Public operator audit. Cases require a signed-in staff session.

use anyhow::Context;
use clap::Subcommand;
use hermod_server::config::FileConfig;
use hermod_server::db::{AuditEntry, Db};
use hermod_server::report_words::{audit_line, count, is_about};

#[derive(Subcommand)]
pub enum AuditCommand {
    /// Public staff actions, oldest first.
    List {
        /// Only what concerns this person or channel.
        #[arg(long)]
        about: Option<String>,
        /// Only what this staff member did: a name, or `operator` for
        /// the command line.
        #[arg(long)]
        admin: Option<String>,
        /// Only from this day on, as 2026-12-01.
        #[arg(long, value_name = "DATE")]
        since: Option<String>,
    },
}

pub async fn audit(cmd: AuditCommand, db: &Db, config: &FileConfig) -> anyhow::Result<()> {
    let AuditCommand::List {
        about,
        admin,
        since,
    } = cmd;
    let domain = &config.server.domain;
    let since = match &since {
        Some(date) => date
            .trim()
            .parse::<jiff::civil::Date>()
            .ok()
            .and_then(|d| jiff::tz::TimeZone::UTC.to_timestamp(d.at(0, 0, 0, 0)).ok())
            .map(|t| t.as_second())
            .with_context(|| format!("{date} is not a date. Type it as 2026-12-01."))?,
        None => 0,
    };
    let entries: Vec<AuditEntry> = db
        .audit_list(since)
        .await?
        .into_iter()
        .filter(|e| {
            e.report.is_none()
                && e.about != "Invite-only channel"
                && !matches!(
                    e.action.as_str(),
                    hermod_server::actions::did::CHANNEL_BLOCKED
                        | hermod_server::actions::did::CHANNEL_UNBLOCKED
                        | hermod_server::actions::did::LINKS_REVOKED
                        | hermod_server::actions::did::UNLISTED
                )
        })
        .filter(|e| {
            about
                .as_deref()
                .is_none_or(|a| is_about(&e.about, a, domain))
        })
        .filter(|e| {
            admin
                .as_deref()
                .is_none_or(|a| is_about(&e.admin, a, domain))
        })
        .collect();
    if entries.is_empty() {
        say!("Nothing is recorded.");
        return Ok(());
    }
    say!("{}.", count(entries.len(), "entry", "entries"));
    for entry in &entries {
        say!("{}", audit_line(entry));
    }
    Ok(())
}
