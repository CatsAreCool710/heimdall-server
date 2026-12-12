//! `heimdall-server report ...`: what people told the server's
//! moderators, for an operator who is one. A report is a claim: what it
//! quotes is what the reporter copied, never a signed message.

use std::path::Path;

use anyhow::bail;
use clap::Subcommand;
use heimdall_proto::Report;
use heimdall_server::config::FileConfig;
use heimdall_server::db::Db;
use heimdall_server::federation::Federation;

#[derive(Subcommand)]
pub enum ReportCommand {
    /// Show the reports that wait, oldest first: who reported whom, where
    /// and why, and whether each may be passed on to another server.
    List,
    /// Pass a report on to the moderators of the server the person it is
    /// about is on or, if they are on this one, of the server that hosts
    /// the conversation. Only if the reporter allowed it, and once. The
    /// reporter's address goes with it only if they chose that.
    Forward {
        /// The report's number, as `report list` shows it.
        id: i64,
    },
    /// Delete a report that was dealt with.
    Dismiss {
        /// The report's number, as `report list` shows it.
        id: i64,
    },
}

/// A time for an operator to read: `2026-12-11 14:03 UTC`.
fn when(at: i64) -> String {
    jiff::Timestamp::from_second(at)
        .map(|t| t.strftime("%Y-%m-%d %H:%M UTC").to_string())
        .unwrap_or_else(|_| at.to_string())
}

/// One report, as `report list` prints it. `earlier` is how many reports
/// before it the same server passed on about the same person on the same
/// day.
fn line(r: &Report, domain: &str, earlier: usize) -> String {
    let who = match (&r.forwarded_by, r.from.is_empty()) {
        (Some(by), true) => format!("someone on {by}, who is not named,"),
        _ => r.from.clone(),
    };
    let place = match (&r.channel, &r.room, &r.hub) {
        (Some(channel), _, _) => format!(" in {channel}"),
        (None, Some(_), Some(hub)) => format!(" in a conversation on {hub}"),
        (None, Some(_), None) => " in a conversation".to_string(),
        (None, None, _) => String::new(),
    };
    let mut line = format!(
        "Report {}, {}: {who} reported {}{place}: {}.",
        r.id,
        when(r.at),
        r.about,
        r.reason.trim_end_matches('.')
    );
    if let Some(quoted) = &r.quoted {
        line.push_str(&format!(" Quoted: {quoted}"));
        if !quoted.ends_with(['.', '!', '?']) {
            line.push('.');
        }
    }
    if let Some(by) = &r.forwarded_by {
        line.push_str(&format!(" Passed on by {by}."));
        if earlier > 0 {
            line.push_str(&format!(
                " {by} passed on {earlier} more about them that day; together they count as one."
            ));
        }
    } else if let Some(to) = &r.passed_to {
        line.push_str(&format!(" Passed on to {to}."));
    } else if let Some(other) = r.other_server(domain) {
        line.push_str(&format!(" {other} is another server; the reporter "));
        line.push_str(match (r.forward, r.forward_with_name) {
            (false, _) => "does not allow passing it on.",
            (true, false) => "allows passing it on, without their name.",
            (true, true) => "allows passing it on, with their name.",
        });
    }
    line
}

/// Every report's line. Reports one server passed on about one person
/// on one day are counted together.
fn lines(reports: &[Report], domain: &str) -> Vec<String> {
    let same = |a: &Report, b: &Report| {
        a.forwarded_by.is_some()
            && a.forwarded_by == b.forwarded_by
            && a.about.eq_ignore_ascii_case(&b.about)
            && a.at.div_euclid(86_400) == b.at.div_euclid(86_400)
    };
    reports
        .iter()
        .enumerate()
        .map(|(n, r)| {
            let earlier = reports[..n].iter().filter(|e| same(e, r)).count();
            line(r, domain, earlier)
        })
        .collect()
}

pub async fn command(
    cmd: ReportCommand,
    db: &Db,
    config: &FileConfig,
    config_path: &Path,
) -> anyhow::Result<()> {
    match cmd {
        ReportCommand::List => {
            let reports = db.reports().await?;
            if reports.is_empty() {
                println!("No reports are waiting.");
                return Ok(());
            }
            println!(
                "{} waiting. Quoted words are what the reporter copied, not proof of what was said.",
                match reports.len() {
                    1 => "1 report".to_string(),
                    n => format!("{n} reports"),
                }
            );
            for line in lines(&reports, &config.server.domain) {
                println!("{line}");
            }
        }
        ReportCommand::Dismiss { id } => {
            if !db.dismiss_report(id).await? {
                bail!("There is no report {id}. `heimdall-server report list` shows them.");
            }
            println!("Report {id} dismissed.");
        }
        ReportCommand::Forward { id } => {
            if !config.federation.enabled {
                bail!(
                    "Federation is off, so a report cannot be passed on. To turn it on, set enabled = true under [federation] in {}, then restart the server.",
                    config_path.display()
                );
            }
            let federation = Federation::open(db, &config.runtime()).await?;
            // Other servers check what this one signs against what the
            // running server publishes.
            federation
                .wait_until_published(config.server.bind, std::time::Duration::from_secs(15))
                .await
                .map_err(|why| anyhow::anyhow!("Cannot pass report {id} on: {why}."))?;
            let result = federation.forward_report(id).await;
            federation.flush_counts().await;
            match result? {
                Ok(done) => println!("{done}"),
                Err(why) => bail!("{why}"),
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(id: i64, about: &str) -> Report {
        Report {
            id,
            from: "kim@example.org".into(),
            about: about.into(),
            room: None,
            channel: None,
            reason: "spam.".into(),
            quoted: None,
            at: 1_765_400_000,
            forward: false,
            forward_with_name: false,
            hub: None,
            forwarded_by: None,
            passed_to: None,
        }
    }

    #[test]
    fn a_report_says_where_it_may_go_and_where_it_came_from() {
        let here = report(1, "sam@example.org");
        assert_eq!(
            line(&here, "example.org", 0),
            "Report 1, 2025-12-10 20:53 UTC: kim@example.org reported sam@example.org: spam."
        );
        let mut there = report(2, "sam@example.net");
        there.quoted = Some("buy this".into());
        assert!(
            line(&there, "example.org", 0).ends_with(
                "Quoted: buy this. example.net is another server; the reporter does not allow passing it on."
            )
        );
        there.forward = true;
        assert!(
            line(&there, "example.org", 0).ends_with("allows passing it on, without their name.")
        );
        there.forward_with_name = true;
        assert!(line(&there, "example.org", 0).ends_with("allows passing it on, with their name."));
        there.passed_to = Some("example.net".into());
        assert!(line(&there, "example.org", 0).ends_with("Passed on to example.net."));
        // In a conversation another server hosts.
        let mut hosted = report(3, "sam@example.org");
        hosted.room = Some("room".into());
        hosted.hub = Some("example.net".into());
        hosted.forward = true;
        assert!(
            line(&hosted, "example.org", 0).contains(
                "reported sam@example.org in a conversation on example.net: spam. example.net is another server"
            )
        );

        // From another server: who made it is not named unless they
        // chose, and several about one person in a day count as one.
        let mut passed = report(4, "sam@example.org");
        passed.from = String::new();
        passed.forwarded_by = Some("example.net".into());
        let mut named = passed.clone();
        named.id = 5;
        named.from = "ana@example.net".into();
        let mut other_day = passed.clone();
        other_day.id = 6;
        other_day.at += 86_400;
        let all = lines(&[passed, named, other_day], "example.org");
        assert_eq!(
            all[0],
            "Report 4, 2025-12-10 20:53 UTC: someone on example.net, who is not named, reported sam@example.org: spam. Passed on by example.net."
        );
        assert!(all[1].contains(": ana@example.net reported sam@example.org"));
        assert!(all[1].ends_with(
            "Passed on by example.net. example.net passed on 1 more about them that day; together they count as one."
        ));
        assert!(all[2].ends_with("Passed on by example.net."));
    }
}
