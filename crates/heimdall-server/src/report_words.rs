//! A report in words, for the staff who read it: the lines of
//! `heimdall-server report list` and `report show`, and of the
//! `/admin/reports` web page.
//!
//! A report is a claim. It holds what its reporter copied out of a
//! conversation, as plain text and plain audio: never a signed message,
//! and nothing else of the conversation.

use heimdall_proto::{Report, ReportAbout, ReportState, ReportedItem, ReportedKind, split_address};

use crate::db::{AuditEntry, Db, KeptReport, Standing};
use crate::reports::{did, outcome_words};

/// Text made safe for one line on the operator's terminal, or in a
/// page. What a report holds was written by other people, some of them
/// on other servers. A control character in it could move the cursor or
/// change what the terminal shows, a mark that reverses the way text
/// reads could hide what it says, and a line break could start a line
/// that passes for one of this server's own, such as "Resolved". The
/// first two are left out, and a line break or a tab becomes a space.
pub fn plain(text: &str) -> String {
    text.chars()
        .filter_map(|c| match c {
            '\n' | '\t' | '\u{2028}' | '\u{2029}' => Some(' '),
            '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => None,
            c if c.is_control() => None,
            c => Some(c),
        })
        .collect()
}

/// Said with every report shown.
pub const NOT_PROOF: &str =
    "What a report holds is what its reporter copied out. It is not proof of what was said.";

/// A time for an operator to read: `2026-12-11 14:03 UTC`.
pub fn when(at: i64) -> String {
    chrono::DateTime::from_timestamp(at, 0)
        .map(|t| t.format("%Y-%m-%d %H:%M UTC").to_string())
        .unwrap_or_else(|| at.to_string())
}

/// A day for an operator to read: `11 December 2026`.
pub fn day(at: i64) -> String {
    chrono::DateTime::from_timestamp(at, 0)
        .map(|t| t.format("%-d %B %Y").to_string())
        .unwrap_or_else(|| at.to_string())
}

pub fn count(n: usize, one: &str, many: &str) -> String {
    match n {
        1 => format!("1 {one}"),
        n => format!("{n} {many}"),
    }
}

/// Whether `about` is what `wanted` names: a full address, or a name on
/// this server.
pub fn is_about(about: &str, wanted: &str, domain: &str) -> bool {
    let wanted = wanted.trim();
    if about.eq_ignore_ascii_case(wanted) {
        return true;
    }
    // A channel, as `#Name@domain`, `#Name` or its bare name.
    if let Some((name, on)) = heimdall_proto::split_channel(about) {
        return heimdall_proto::typed_channel(wanted).is_ok_and(|typed| {
            heimdall_proto::channel_key(typed.name) == heimdall_proto::channel_key(name)
                && typed.domain.unwrap_or(domain).eq_ignore_ascii_case(on)
        });
    }
    // A person, with or without `@` in front.
    heimdall_proto::typed_person(wanted).is_ok_and(|(name, on)| {
        heimdall_proto::same_address(about, &format!("{name}@{}", on.unwrap_or(domain)))
    })
}

/// Whom or what a report is about, in words.
pub fn about_words(about: &ReportAbout) -> String {
    match about {
        ReportAbout::Person { address } | ReportAbout::Channel { address } => address.clone(),
        ReportAbout::PrivateChannel { room } => format!("the invite-only channel {room}"),
    }
}

/// Who made a report, in words.
pub fn reporter_words(r: &Report) -> String {
    match (&r.forwarded_by, r.from.is_empty()) {
        (Some(by), true) => format!("someone on {by}, who is not named"),
        (None, true) => "a deleted account".to_string(),
        _ => r.from.clone(),
    }
}

/// Where what a report holds was said, in words, or nothing.
pub fn place_words(r: &Report) -> Option<String> {
    match (&r.channel, &r.room, &r.hub) {
        (Some(channel), _, _) => Some(channel.clone()),
        (None, Some(_), Some(hub)) => Some(format!("a conversation on {hub}")),
        (None, Some(_), None) => Some("a conversation".to_string()),
        (None, None, _) => None,
    }
}

/// Where a report stands, in words.
pub fn state_words(r: &Report) -> String {
    match (r.state, r.outcome) {
        (ReportState::Open, _) => "open".to_string(),
        (ReportState::Withdrawn, _) => "withdrawn by its reporter".to_string(),
        (ReportState::Resolved, Some(outcome)) => format!("resolved, {}", outcome_words(outcome)),
        (ReportState::Resolved, None) => "resolved".to_string(),
    }
}

/// Whether a report may be passed on, was, or came from another server.
pub fn passing_words(r: &Report, domain: &str) -> Option<String> {
    if let Some(by) = &r.forwarded_by {
        return Some(format!("Passed on by {by}."));
    }
    if let Some(to) = &r.passed_to {
        return Some(format!("Passed on to {to}."));
    }
    let other = r.other_server(domain)?;
    Some(format!(
        "{other} is another server; the reporter {}",
        match (r.forward, r.forward_with_name, r.forward_note) {
            (false, _, _) => "does not allow passing it on.".to_string(),
            (true, name, note) => format!(
                "allows passing it on, {} their name and {} their note.",
                if name { "with" } else { "without" },
                if note { "with" } else { "without" }
            ),
        }
    ))
}

/// How many recordings a report's items hold.
pub fn recordings(items: &[ReportedItem]) -> usize {
    items
        .iter()
        .filter(|i| {
            matches!(
                &i.kind,
                ReportedKind::Voice { audio, kept_audio, .. } if audio.is_some() || *kept_audio > 0
            )
        })
        .count()
}

/// One report's line in `report list`.
pub fn line(kept: &KeptReport, domain: &str) -> String {
    let r = &kept.report;
    let mut line = format!(
        "Report {}, {}: from {}, {}",
        r.id,
        when(r.at),
        reporter_words(r),
        r.category.label()
    );
    if let Some(place) = place_words(r) {
        line.push_str(&format!(", in {place}"));
    }
    if kept.contents {
        line.push_str(&format!(", {}", count(r.items.len(), "item", "items")));
        match recordings(&r.items) {
            0 => {}
            n => line.push_str(&format!(", {}", count(n, "recording", "recordings"))),
        }
        if !r.note.is_empty() {
            line.push_str(", with a note");
        }
    }
    line.push('.');
    if r.state != ReportState::Open {
        line.push_str(&format!(" It is {}.", state_words(r)));
        if !kept.contents && r.state == ReportState::Resolved {
            line.push_str(" What it held is deleted.");
        }
    }
    if let Some(passing) = passing_words(r, domain) {
        line.push(' ');
        line.push_str(&passing);
    }
    line
}

/// How many different reporters made these reports. Reports one server
/// passed on about one person on one day count as one, whoever made
/// them.
pub fn reporters(reports: &[&KeptReport]) -> usize {
    let mut seen = std::collections::HashSet::new();
    for kept in reports {
        let r = &kept.report;
        seen.insert(match &r.forwarded_by {
            Some(by) => format!("{by} {}", r.at.div_euclid(86_400)),
            None if r.from.is_empty() => format!("deleted {}", r.id),
            None => heimdall_proto::account_key(&r.from),
        });
    }
    seen.len()
}

/// The reports about one person or channel, with a line that sums up
/// the open ones.
pub struct Group<'a> {
    pub about: &'a ReportAbout,
    pub summary: String,
    pub reports: Vec<&'a KeptReport>,
}

/// The lines of `report list`: for each person or channel, a line that
/// sums up the reports about them, then one line for each report.
pub fn lines(reports: &[KeptReport], domain: &str) -> Vec<String> {
    let mut out = Vec::new();
    for group in groups(reports) {
        out.push(group.summary);
        out.extend(group.reports.iter().map(|kept| line(kept, domain)));
    }
    out
}

/// The reports grouped by whom or what they are about, in the order
/// given.
pub fn groups(reports: &[KeptReport]) -> Vec<Group<'_>> {
    let mut subjects: Vec<&ReportAbout> = Vec::new();
    for kept in reports {
        if !subjects.contains(&&kept.report.about) {
            subjects.push(&kept.report.about);
        }
    }
    let mut out = Vec::new();
    for about in subjects {
        let all: Vec<&KeptReport> = reports
            .iter()
            .filter(|k| &k.report.about == about)
            .collect();
        let open: Vec<&KeptReport> = all
            .iter()
            .copied()
            .filter(|k| k.report.state == ReportState::Open)
            .collect();
        let mut summary = format!("{}: ", about_words(about));
        if open.is_empty() {
            summary.push_str("no open reports.");
        } else {
            let mut categories: Vec<(heimdall_proto::ReportCategory, usize)> = Vec::new();
            for kept in &open {
                match categories
                    .iter_mut()
                    .find(|(c, _)| *c == kept.report.category)
                {
                    Some((_, n)) => *n += 1,
                    None => categories.push((kept.report.category, 1)),
                }
            }
            let first = open.iter().map(|k| k.report.at).min().unwrap_or_default();
            summary.push_str(&format!(
                "{} from {} since {}. {}.",
                count(open.len(), "open report", "open reports"),
                count(reporters(&open), "reporter", "reporters"),
                day(first),
                categories
                    .iter()
                    .map(|(c, n)| format!("{} ({n})", c.label()))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
            let mut servers: Vec<&str> = open
                .iter()
                .filter_map(|k| k.report.forwarded_by.as_deref())
                .collect();
            servers.sort_unstable();
            servers.dedup();
            for server in servers {
                let n = open
                    .iter()
                    .filter(|k| k.report.forwarded_by.as_deref() == Some(server))
                    .count();
                if n > 1 {
                    summary.push_str(&format!(
                        " {server} passed on {n} of them; those it passed on in one day count as one reporter."
                    ));
                }
            }
        }
        out.push(Group {
            about,
            summary,
            reports: all,
        });
    }
    out
}

/// What came of someone's earlier reports, in a sentence.
pub fn standing_words(who: &str, s: Standing) -> String {
    let none = |n: u32| match n {
        0 => "none".to_string(),
        n => n.to_string(),
    };
    format!(
        "{who} has sent {}: {} led to action, {} to none, {} found false, {} withdrawn, {} open.",
        count(s.sent as usize, "report", "reports"),
        none(s.acted),
        none(s.no_action),
        none(s.found_false),
        none(s.withdrawn),
        none(s.open)
    )
}

/// One item of a report, as `report show` prints it.
pub fn item_words(n: usize, item: &ReportedItem) -> String {
    let what = match &item.kind {
        ReportedKind::Text { text } => text.clone(),
        ReportedKind::Welcome { text } => format!("the channel's welcome message: {text}"),
        ReportedKind::Voice {
            millis,
            audio,
            kept_audio,
        } => {
            let seconds = count(millis.div_ceil(1000) as usize, "second", "seconds");
            match audio.as_ref().map_or(*kept_audio as usize, Vec::len) {
                0 => format!("a voice message, {seconds}, without its recording"),
                bytes => format!(
                    "a voice message, {seconds}, with a recording of {}",
                    count(bytes.div_ceil(1024), "kilobyte", "kilobytes")
                ),
            }
        }
    };
    format!("{n}. {}, {}: {what}", item.from, when(item.at))
}

/// One line of `audit list`.
pub fn audit_line(e: &AuditEntry) -> String {
    let mut line = format!(
        "{}. {}: {} {} {}",
        e.id,
        when(e.at),
        e.admin,
        e.action,
        e.about
    );
    if let Some(report) = &e.report {
        line.push_str(&format!(" (report {report})"));
    }
    if !e.detail.is_empty() {
        line.push_str(&format!(": {}", e.detail));
    }
    line.push('.');
    line
}

/// A report in full, line by line: what it holds, its reporter's
/// earlier reports, how old the accounts are, and what the staff did
/// before about the same person or channel. `kept` comes with its
/// recordings or without; only their sizes are said.
pub async fn shown(db: &Db, domain: &str, kept: &KeptReport) -> anyhow::Result<Vec<String>> {
    let r = &kept.report;
    let mut out = vec![
        format!("Report {}, {}.", r.id, state_words(r)),
        format!("From: {}", reporter_words(r)),
        format!("About: {}", about_words(&r.about)),
        format!("What happened: {}", r.category.label()),
    ];
    if let Some(place) = place_words(r) {
        out.push(format!("In: {place}"));
    }
    out.push(format!("Made: {}", when(r.at)));
    if let (Some(at), Some(by)) = (kept.resolved_at, &kept.resolved_by) {
        out.push(format!("Resolved: {} by {by}", when(at)));
    }
    if !kept.contents {
        out.push("What it held is deleted.".into());
    } else {
        match r.items.len() {
            0 => out.push("It holds no items.".into()),
            n => {
                out.push(format!("{}:", count(n, "item", "items")));
                for (n, item) in r.items.iter().enumerate() {
                    out.push(item_words(n + 1, item));
                }
            }
        }
        match r.note.as_str() {
            "" => out.push("No note.".into()),
            note => out.push(format!("Note: {note}")),
        }
    }
    if let Some(passing) = passing_words(r, domain) {
        out.push(passing);
    }
    if let Some(reporter) = kept.reporter {
        out.push(standing_words(
            &r.from,
            db.reporter_standing(reporter).await?,
        ));
        if let Some((_, made)) = db.reporter_state(reporter).await? {
            out.push(format!("{}'s account was made on {}.", r.from, day(made)));
        }
    } else if let Some(by) = &r.forwarded_by {
        out.push(standing_words(by, db.server_standing(by).await?));
    }
    if let ReportAbout::Person { address } = &r.about
        && let (name, Some(d)) = split_address(address)
        && d.eq_ignore_ascii_case(domain)
    {
        match db.find_user(name).await? {
            Some(account) => {
                if let Some((_, made)) = db.reporter_state(account.id).await? {
                    out.push(format!("{address}'s account was made on {}.", day(made)));
                }
            }
            None => out.push(format!("There is no account {address} on this server.")),
        }
    }
    let earlier: Vec<AuditEntry> = db
        .audit_list(0)
        .await?
        .into_iter()
        .filter(|e| is_about(&e.about, r.about.name(), domain) && e.action != did::READ)
        .collect();
    if !earlier.is_empty() {
        out.push(format!(
            "What the staff did before about {}:",
            about_words(&r.about)
        ));
        out.extend(earlier.iter().map(audit_line));
    }
    out.push(NOT_PROOF.into());
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use heimdall_proto::{ReportCategory, ReportOutcome};

    #[test]
    fn what_a_report_holds_cannot_write_on_the_operators_terminal() {
        // A message that tries to clear the screen, forge a line of
        // this command's own, and read backwards.
        let item = ReportedItem {
            seq: None,
            from: "sam@example.net\x1b]0;owned\x07".into(),
            at: 1_765_400_000,
            kind: ReportedKind::Text {
                text: "hello\x1b[2J\r\nResolved: today by operator\u{202e}\ttxt.exe".into(),
            },
        };
        let line = plain(&item_words(1, &item));
        assert!(!line.chars().any(char::is_control), "{line:?}");
        assert!(!line.contains('\u{202e}'));
        assert_eq!(line.lines().count(), 1);
        assert!(line.contains("hello[2J Resolved: today by operator txt.exe"));
        assert!(line.starts_with("1. sam@example.net]0;owned, "));
        // What is plain already is left as it is.
        assert_eq!(
            plain("Kim said: \u{e9}t\u{e9} 2025."),
            "Kim said: \u{e9}t\u{e9} 2025."
        );
    }

    fn kept(id: &str, about: &str) -> KeptReport {
        KeptReport {
            report: Report {
                id: id.into(),
                from: "kim@example.org".into(),
                about: ReportAbout::Person {
                    address: about.into(),
                },
                category: ReportCategory::Spam,
                note: String::new(),
                items: Vec::new(),
                room: None,
                channel: None,
                at: 1_765_400_000,
                state: ReportState::Open,
                outcome: None,
                forward: false,
                forward_with_name: false,
                forward_note: false,
                hub: None,
                forwarded_by: None,
                passed_to: None,
            },
            reporter: Some(1),
            contents: true,
            resolved_at: None,
            resolved_by: None,
        }
    }

    #[test]
    fn a_report_says_what_it_holds_where_it_may_go_and_where_it_came_from() {
        let mut here = kept("a1", "sam@example.org");
        assert_eq!(
            line(&here, "example.org"),
            "Report a1, 2025-12-10 20:53 UTC: from kim@example.org, Spam, 0 items."
        );
        here.report.items = vec![
            ReportedItem {
                seq: None,
                from: "sam@example.org".into(),
                at: 1_765_400_000,
                kind: ReportedKind::Text {
                    text: "buy this".into(),
                },
            },
            ReportedItem {
                seq: None,
                from: "sam@example.org".into(),
                at: 1_765_400_000,
                kind: ReportedKind::Voice {
                    millis: 7400,
                    audio: None,
                    kept_audio: 2000,
                },
            },
        ];
        here.report.note = "every day".into();
        here.report.channel = Some("#Lobby@example.org".into());
        assert_eq!(
            line(&here, "example.org"),
            "Report a1, 2025-12-10 20:53 UTC: from kim@example.org, Spam, in #Lobby@example.org, 2 items, 1 recording, with a note."
        );
        assert_eq!(
            item_words(1, &here.report.items[0]),
            "1. sam@example.org, 2025-12-10 20:53 UTC: buy this"
        );
        assert_eq!(
            item_words(2, &here.report.items[1]),
            "2. sam@example.org, 2025-12-10 20:53 UTC: a voice message, 8 seconds, with a recording of 2 kilobytes"
        );

        // About someone on another server.
        let mut there = kept("a2", "sam@example.net");
        assert!(line(&there, "example.org").ends_with(
            "0 items. example.net is another server; the reporter does not allow passing it on."
        ));
        there.report.forward = true;
        assert!(
            line(&there, "example.org")
                .ends_with("allows passing it on, without their name and without their note.")
        );
        there.report.forward_with_name = true;
        there.report.forward_note = true;
        assert!(
            line(&there, "example.org")
                .ends_with("allows passing it on, with their name and with their note.")
        );
        there.report.passed_to = Some("example.net".into());
        assert!(line(&there, "example.org").ends_with("Passed on to example.net."));

        // In a conversation another server hosts.
        let mut hosted = kept("a3", "sam@example.org");
        hosted.report.room = Some("room".into());
        hosted.report.hub = Some("example.net".into());
        hosted.report.forward = true;
        assert!(line(&hosted, "example.org").contains(
            "Spam, in a conversation on example.net, 0 items. example.net is another server"
        ));

        // Resolved, and what it held deleted.
        let mut done = kept("a4", "sam@example.org");
        done.report.state = ReportState::Resolved;
        done.report.outcome = Some(ReportOutcome::False);
        done.contents = false;
        assert_eq!(
            line(&done, "example.org"),
            "Report a4, 2025-12-10 20:53 UTC: from kim@example.org, Spam. It is resolved, found false. What it held is deleted."
        );
    }

    #[test]
    fn reports_are_listed_by_whom_they_are_about() {
        let first = kept("a1", "sam@example.org");
        let mut second = kept("a2", "sam@example.org");
        second.report.from = "ana@example.org".into();
        second.report.category = ReportCategory::Harassment;
        // From another server: who made it is not named unless they
        // chose, and several about one person in a day count as one.
        let mut passed = kept("a3", "sam@example.org");
        passed.report.from = String::new();
        passed.report.forwarded_by = Some("example.net".into());
        passed.reporter = None;
        let mut named = passed.clone();
        named.report.id = "a4".into();
        named.report.from = "bo@example.net".into();
        let other = kept("a5", "Lobby@example.org");
        let all = lines(&[first, second, passed, named, other], "example.org");
        assert_eq!(
            all[0],
            "sam@example.org: 4 open reports from 3 reporters since 10 December 2025. Spam (3), Harassment or threats (1). example.net passed on 2 of them; those it passed on in one day count as one reporter."
        );
        assert!(all[1].starts_with("Report a1, "));
        assert!(all[3].contains(": from someone on example.net, who is not named, Spam"));
        assert!(all[3].ends_with("Passed on by example.net."));
        assert!(all[4].contains(": from bo@example.net, Spam"));
        assert_eq!(
            all[5],
            "Lobby@example.org: 1 open report from 1 reporter since 10 December 2025. Spam (1)."
        );
        assert_eq!(all.len(), 7);
    }

    #[test]
    fn standing_and_the_record_read_as_sentences() {
        assert_eq!(
            standing_words(
                "kim@example.org",
                Standing {
                    sent: 6,
                    open: 1,
                    acted: 3,
                    no_action: 2,
                    found_false: 0,
                    withdrawn: 0
                }
            ),
            "kim@example.org has sent 6 reports: 3 led to action, 2 to none, none found false, none withdrawn, 1 open."
        );
        assert_eq!(
            audit_line(&AuditEntry {
                id: 4,
                at: 1_765_400_000,
                admin: "operator".into(),
                action: did::RESOLVED.into(),
                about: "sam@example.org".into(),
                report: Some("a1".into()),
                detail: "acted".into(),
            }),
            "4. 2025-12-10 20:53 UTC: operator resolved a report about sam@example.org (report a1): acted."
        );
        assert!(is_about("sam@example.org", "Sam", "example.org"));
        assert!(is_about(
            "sam@example.net",
            "sam@example.net",
            "example.org"
        ));
        assert!(!is_about("sam@example.net", "sam", "example.org"));
        assert!(is_about("operator", "operator", "example.org"));
        // A person may be typed with @ in front.
        assert!(is_about(
            "sam@example.net",
            "@sam@example.net",
            "example.org"
        ));
        // A channel by its address, or by its name on this server.
        for typed in ["#Lobby@example.org", "#lobby", "Lobby"] {
            assert!(
                is_about("#Lobby@example.org", typed, "example.org"),
                "{typed}"
            );
        }
        assert!(!is_about("#Lobby@example.net", "Lobby", "example.org"));
        assert!(!is_about(
            "#Lobby@example.org",
            "Lobby@example.org",
            "example.org"
        ));
        // A person and a channel of one name are not each other.
        assert!(!is_about("lobby@example.org", "#Lobby", "example.org"));
    }
}
