//! `heimdall-server report ...` and `heimdall-server audit ...`: what
//! people chose to show the server's admins, for an operator who is
//! one, and what the staff did with it.
//!
//! A report is a claim. It holds what its reporter copied out of a
//! conversation, as plain text and plain audio: never a signed message,
//! and nothing else of the conversation.

use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use clap::Subcommand;
use heimdall_proto::{ReportOutcome, ReportState, ReportedKind};
use heimdall_server::config::FileConfig;
use heimdall_server::db::{AuditEntry, Db, KeptReport};
use heimdall_server::federation::Federation;
use heimdall_server::report_words::{NOT_PROOF, audit_line, count, is_about, lines, plain, shown};
use heimdall_server::reports::{OPERATOR, did, outcome_words};

/// Prints one line, made safe for the terminal ([`plain`]).
macro_rules! say {
    ($($arg:tt)*) => {
        $crate::output::line(format_args!("{}", plain(&format!($($arg)*))))
    };
}

#[derive(Subcommand)]
pub enum ReportCommand {
    /// Show the open reports, grouped by whom or what they are about:
    /// who reported, what kind of thing happened, how much each holds,
    /// and whether each may be passed on to another server.
    List {
        /// Also the reports that were resolved or withdrawn, as long
        /// as the server remembers them.
        #[arg(long)]
        all: bool,
        /// Only the reports about this person or channel: a name on
        /// this server, or a full address.
        #[arg(long)]
        about: Option<String>,
    },
    /// Show one report in full: what it holds, its reporter's earlier
    /// reports, and what the staff did before about the same person or
    /// channel.
    Show {
        /// The report's id, as `report list` shows it, or the start of
        /// it.
        id: String,
        /// Write the report's recordings into this folder, as Ogg Opus
        /// files, to play them in another program.
        #[arg(long, value_name = "DIR")]
        save_audio: Option<PathBuf>,
    },
    /// Say what came of a report: acted, no-action or false. Its
    /// reporter is told that the admins looked at it, and not what
    /// they did.
    Resolve {
        /// The report's id, or the start of it.
        id: String,
        /// acted, no-action or false.
        outcome: String,
    },
    /// Pass a report on to the admins of the server the person or
    /// channel it is about is on or, if that is this one, of the server
    /// that hosts the conversation. Only if the reporter allowed it,
    /// and once. The reporter's address and note go with it only if
    /// they chose that.
    Forward {
        /// The report's id, or the start of it.
        id: String,
    },
    /// Delete a report and what the server remembers of it, at once.
    Delete {
        /// The report's id, or the start of it.
        id: String,
    },
}

#[derive(Subcommand)]
pub enum AuditCommand {
    /// Show what the staff did with reports, oldest first: who, when,
    /// what, and about whom.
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

/// The report `id` names: its whole id, or the start of one and only
/// one.
async fn find(db: &Db, id: &str) -> anyhow::Result<KeptReport> {
    let id = id.trim().to_lowercase();
    if let Some(kept) = db.report(&id).await? {
        return Ok(kept);
    }
    let mut matches: Vec<KeptReport> = db
        .reports(true)
        .await?
        .into_iter()
        .filter(|k| !id.is_empty() && k.report.id.starts_with(&id))
        .collect();
    match matches.len() {
        0 => bail!("There is no report {id}. `heimdall-server report list --all` shows them."),
        1 => Ok(matches.remove(0)),
        n => bail!("{n} reports have an id that starts with {id}. Type more of it."),
    }
}

async fn show(
    db: &Db,
    config: &FileConfig,
    id: &str,
    save_audio: Option<PathBuf>,
) -> anyhow::Result<()> {
    let id = find(db, id).await?.report.id;
    let kept = db
        .report_with_audio(&id)
        .await?
        .with_context(|| format!("There is no report {id}."))?;
    let r = &kept.report;
    for line in shown(db, &config.server.domain, &kept).await? {
        say!("{line}");
    }
    db.audit(OPERATOR, did::READ, r.about.name(), Some(&id), "")
        .await?;
    if let Some(dir) = save_audio {
        let mut saved = 0;
        for (n, item) in r.items.iter().enumerate() {
            if let ReportedKind::Voice {
                audio: Some(audio), ..
            } = &item.kind
            {
                std::fs::create_dir_all(&dir)
                    .with_context(|| format!("making the folder {}", dir.display()))?;
                let path = dir.join(format!("report-{id}-item-{}.ogg", n + 1));
                std::fs::write(&path, audio)
                    .with_context(|| format!("writing {}", path.display()))?;
                say!("Saved item {} to {}.", n + 1, path.display());
                saved += 1;
            }
        }
        if saved == 0 {
            say!("Report {id} holds no recordings.");
        } else {
            db.audit(OPERATOR, did::SAVED, r.about.name(), Some(&id), "")
                .await?;
        }
    }
    Ok(())
}

pub async fn command(
    cmd: ReportCommand,
    db: &Db,
    config: &FileConfig,
    config_path: &Path,
) -> anyhow::Result<()> {
    match cmd {
        ReportCommand::List { all, about } => {
            let domain = &config.server.domain;
            let reports: Vec<KeptReport> = db
                .reports(all)
                .await?
                .into_iter()
                .filter(|k| {
                    about
                        .as_deref()
                        .is_none_or(|a| is_about(k.report.about.name(), a, domain))
                })
                .collect();
            if reports.is_empty() {
                say!(
                    "{}",
                    match (all, &about) {
                        (false, None) => "No reports are open.".to_string(),
                        (true, None) => "The server remembers no reports.".to_string(),
                        (false, Some(a)) => format!("No reports about {a} are open."),
                        (true, Some(a)) => format!("The server remembers no reports about {a}."),
                    }
                );
                return Ok(());
            }
            let open = reports
                .iter()
                .filter(|k| k.report.state == ReportState::Open)
                .count();
            say!(
                "{}. {NOT_PROOF}",
                if all {
                    format!(
                        "{}, {open} of them open",
                        count(reports.len(), "report", "reports")
                    )
                } else {
                    count(open, "open report", "open reports")
                }
            );
            for line in lines(&reports, domain) {
                say!("{line}");
            }
        }
        ReportCommand::Show { id, save_audio } => show(db, config, &id, save_audio).await?,
        ReportCommand::Resolve { id, outcome } => {
            let Some(outcome) = ReportOutcome::named(&outcome) else {
                bail!("{outcome} is not an outcome. Type acted, no-action or false.");
            };
            let kept = find(db, &id).await?;
            let id = kept.report.id;
            if !db
                .resolve_report(&id, outcome, OPERATOR, heimdall_server::history::now())
                .await?
            {
                bail!("Report {id} is not open.");
            }
            db.audit(
                OPERATOR,
                did::RESOLVED,
                kept.report.about.name(),
                Some(&id),
                outcome.name(),
            )
            .await?;
            say!("Report {id} is resolved: {}.", outcome_words(outcome));
            if kept.reporter.is_some() {
                say!(
                    "Its reporter is told that the admins looked at it, and not what they did: within a minute if the server is running and they are logged in, or when they next log in."
                );
            }
        }
        ReportCommand::Delete { id } => {
            let kept = find(db, &id).await?;
            let id = kept.report.id;
            db.delete_report(&id).await?;
            db.audit(
                OPERATOR,
                did::DELETED,
                kept.report.about.name(),
                Some(&id),
                "",
            )
            .await?;
            say!("Report {id} is deleted, with what the server remembered of it.");
        }
        ReportCommand::Forward { id } => {
            if !config.federation.enabled {
                bail!(
                    "Federation is off, so a report cannot be passed on. To turn it on, set enabled = true under [federation] in {}, then restart the server.",
                    config_path.display()
                );
            }
            let id = find(db, &id).await?.report.id;
            let federation = Federation::open(db, &config.runtime()).await?;
            // Other servers check what this one signs against what the
            // running server publishes.
            federation
                .wait_until_published(config.server.bind, std::time::Duration::from_secs(15))
                .await
                .map_err(|why| anyhow::anyhow!("Cannot pass report {id} on: {why}."))?;
            let result = federation.forward_report(&id, OPERATOR).await;
            federation.flush_counts().await;
            match result? {
                Ok(done) => say!("{done}"),
                Err(why) => bail!("{why}"),
            }
        }
    }
    Ok(())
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
