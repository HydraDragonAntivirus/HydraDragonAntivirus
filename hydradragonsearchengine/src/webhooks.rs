//! Webhook / messaging API discovery.
//!
//! Malware and credential stealers exfiltrate through messaging APIs: a
//! Telegram bot endpoint, a Discord webhook, a Slack or Teams hook. Those URLs
//! (and the bare bot tokens) are extracted from page content and written to
//! `reports/webhooks.csv` so the C2 endpoints can be blocked / reported.

use regex::Regex;
use std::collections::HashSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebhookKind {
    TelegramBot,
    TelegramToken,
    DiscordWebhook,
    SlackWebhook,
    TeamsWebhook,
    MattermostWebhook,
    GenericWebhook,
}

impl WebhookKind {
    pub fn name(&self) -> &'static str {
        match self {
            WebhookKind::TelegramBot => "telegram_bot_api",
            WebhookKind::TelegramToken => "telegram_bot_token",
            WebhookKind::DiscordWebhook => "discord_webhook",
            WebhookKind::SlackWebhook => "slack_webhook",
            WebhookKind::TeamsWebhook => "teams_webhook",
            WebhookKind::MattermostWebhook => "mattermost_webhook",
            WebhookKind::GenericWebhook => "generic_webhook",
        }
    }
    /// AbuseIPDB-ish short tag used in comments.
    pub fn short(&self) -> &'static str {
        match self {
            WebhookKind::TelegramBot | WebhookKind::TelegramToken => "telegram",
            WebhookKind::DiscordWebhook => "discord",
            WebhookKind::SlackWebhook => "slack",
            WebhookKind::TeamsWebhook => "teams",
            WebhookKind::MattermostWebhook => "mattermost",
            WebhookKind::GenericWebhook => "webhook",
        }
    }
    /// Only exfiltration-capable endpoints matter; a bare token is weaker.
    pub fn is_exfil_endpoint(&self) -> bool {
        !matches!(self, WebhookKind::TelegramToken)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebhookHit {
    pub kind: WebhookKind,
    pub value: String,
}

struct Patterns {
    telegram_api: Regex,
    telegram_token: Regex,
    discord: Regex,
    slack: Regex,
    teams: Regex,
    mattermost: Regex,
    generic: Regex,
}

fn patterns() -> &'static Patterns {
    use std::sync::OnceLock;
    static P: OnceLock<Patterns> = OnceLock::new();
    P.get_or_init(|| Patterns {
        // https://api.telegram.org/bot<token>/<method>
        telegram_api: Regex::new(
            r"(?i)https?://api\.telegram\.org/bot\d{5,}:[A-Za-z0-9_-]{20,}/[A-Za-z_]+",
        )
        .unwrap(),
        // bare bot token: <bot_id>:<secret>
        telegram_token: Regex::new(r"\b\d{8,11}:[A-Za-z0-9_-]{30,}\b").unwrap(),
        // https://discord.com/api/webhooks/<id>/<token>
        discord: Regex::new(
            r"(?i)https?://(?:(?:ptb|canary)\.)?discord(?:app)?\.com/api/(?:v\d+/)?webhooks/\d{10,25}/[A-Za-z0-9_-]{30,}",
        )
        .unwrap(),
        // https://hooks.slack.com/services/T.../B.../...
        slack: Regex::new(
            r"(?i)https?://hooks\.slack\.com/services/[A-Z0-9]{6,}/[A-Z0-9]{6,}/[A-Za-z0-9]{10,}",
        )
        .unwrap(),
        // https://....webhook.office.com/webhookb2/...  (Teams)
        teams: Regex::new(
            r"(?i)https?://[a-z0-9-]+\.webhook\.office\.com/webhookb2/[A-Za-z0-9@/_\-]{20,}",
        )
        .unwrap(),
        // https://<host>/hooks/<id>  (Mattermost / Rocket.Chat)
        mattermost: Regex::new(
            r"(?i)https?://[a-z0-9.\-]+/hooks/[a-z0-9]{20,}",
        )
        .unwrap(),
        // any other explicit webhook endpoint
        generic: Regex::new(
            r#"(?i)https?://[a-z0-9.\-]+(?::\d+)?/[^\s"'<>()]*webhook[a-z0-9/_\-?=&.]*"#,
        )
        .unwrap(),
    })
}

/// Find messaging / webhook API endpoints in a block of text.
pub fn extract(text: &str) -> Vec<WebhookHit> {
    let p = patterns();
    let mut hits: Vec<WebhookHit> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    let mut push = |kind: WebhookKind, value: &str, hits: &mut Vec<WebhookHit>, seen: &mut HashSet<String>| {
        let v = value.trim().trim_end_matches(|c: char| matches!(c, '.' | ',' | ';' | ')' | '}'));
        if v.len() < 12 {
            return;
        }
        if seen.insert(format!("{}|{}", kind.name(), v)) {
            hits.push(WebhookHit {
                kind,
                value: v.to_string(),
            });
        }
    };

    for m in p.telegram_api.find_iter(text) {
        push(WebhookKind::TelegramBot, m.as_str(), &mut hits, &mut seen);
    }
    for m in p.discord.find_iter(text) {
        push(WebhookKind::DiscordWebhook, m.as_str(), &mut hits, &mut seen);
    }
    for m in p.slack.find_iter(text) {
        push(WebhookKind::SlackWebhook, m.as_str(), &mut hits, &mut seen);
    }
    for m in p.teams.find_iter(text) {
        push(WebhookKind::TeamsWebhook, m.as_str(), &mut hits, &mut seen);
    }
    for m in p.mattermost.find_iter(text) {
        push(WebhookKind::MattermostWebhook, m.as_str(), &mut hits, &mut seen);
    }
    for m in p.generic.find_iter(text) {
        let v = m.as_str();
        // do not double-report an endpoint already matched by a specific rule
        if hits.iter().any(|h| v.starts_with(&h.value) || h.value == v) {
            continue;
        }
        push(WebhookKind::GenericWebhook, v, &mut hits, &mut seen);
    }
    // A bare Telegram token is only interesting when no full API URL was found.
    if !hits.iter().any(|h| h.kind == WebhookKind::TelegramBot) {
        for m in p.telegram_token.find_iter(text) {
            push(WebhookKind::TelegramToken, m.as_str(), &mut hits, &mut seen);
        }
    }
    hits
}

/// Shorten a token-bearing URL for terminal output: keep the host and the
/// first 8 characters of the secret part, drop the rest.
pub fn redact(value: &str) -> String {
    match value.split_once("://") {
        Some((_, rest)) => {
            let (host, tail) = match rest.find('/') {
                Some(i) => (&rest[..i], &rest[i..]),
                None => (rest, ""),
            };
            let keep: String = tail.chars().take(24).collect();
            if tail.chars().count() > 24 {
                format!("{host}{keep}...")
            } else {
                format!("{host}{tail}")
            }
        }
        None => value.chars().take(24).collect(),
    }
}

/// Append-only `webhooks.csv` writer (deduplicated by value).
pub struct WebhookLog {
    path: PathBuf,
    seen: Mutex<HashSet<String>>,
    pub enabled: bool,
}

impl WebhookLog {
    pub fn new(reports_dir: &Path, enabled: bool) -> WebhookLog {
        std::fs::create_dir_all(reports_dir).ok();
        let path = reports_dir.join("webhooks.csv");
        if !path.exists() {
            let _ = std::fs::write(
                &path,
                "IP,SourceURL,Type,Value,FirstSeen\n",
            );
        }
        WebhookLog {
            path,
            seen: Mutex::new(HashSet::new()),
            enabled,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn record(&self, ip: &str, source_url: &str, hit: &WebhookHit) {
        if !self.enabled {
            return;
        }
        let key = format!("{}|{}", hit.kind.name(), hit.value);
        {
            let mut seen = self.seen.lock().unwrap();
            if !seen.insert(key) {
                return;
            }
        }
        let now = chrono::Utc::now().to_rfc3339();
        let line = format!(
            "{ip},\"{src}\",{kind},\"{value}\",{now}\n",
            src = source_url.replace('"', "'"),
            kind = hit.kind.name(),
            value = hit.value.replace('"', "'"),
        );
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
        {
            let _ = f.write_all(line.as_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_telegram_and_discord() {
        let text = r#"
            fetch("https://api.telegram.org/bot123456789:AbCdEfGhIjKlMnOpQrStUvWxYz0123456789/sendMessage")
            const w = "https://discord.com/api/webhooks/1234567890123456789/abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
            slack = https://hooks.slack.com/services/T01234567/B01234567/abcdefghijklmnopqrstuvwx
            other = https://evil.top/api/webhook/send?x=1
        "#;
        let hits = extract(text);
        let kinds: Vec<&str> = hits.iter().map(|h| h.kind.name()).collect();
        assert!(kinds.contains(&"telegram_bot_api"), "{kinds:?}");
        assert!(kinds.contains(&"discord_webhook"), "{kinds:?}");
        assert!(kinds.contains(&"slack_webhook"), "{kinds:?}");
        assert!(kinds.contains(&"generic_webhook"), "{kinds:?}");
    }

    #[test]
    fn bare_token_only_when_no_api_url() {
        let token = "123456789:AbCdEfGhIjKlMnOpQrStUvWxYz0123456789";
        let hits = extract(&format!("var t = '{token}';"));
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].kind, WebhookKind::TelegramToken);
        let with_url = extract(&format!(
            "https://api.telegram.org/bot{token}/sendMessage"
        ));
        assert!(with_url.iter().all(|h| h.kind != WebhookKind::TelegramToken));
    }

    #[test]
    fn ignores_plain_pages() {
        let hits = extract("<html><body>Hello, this is just a normal page.</body></html>");
        assert!(hits.is_empty());
    }
}
