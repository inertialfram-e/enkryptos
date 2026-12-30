use crate::MailError;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use enkryptos_core::{
    AuthMechanism, CompositeClassifier, IncomingReply, MailboxConfig, PiiRedactor,
    ReplyClassification, ReplyClassifier,
};
use enkryptos_vault::{ImapCursor, ReceivedReply, Vault};
use futures_util::TryStreamExt;
use mail_parser::{HeaderValue, MessageParser};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use uuid::Uuid;

/// Raw message fetched from an IMAP folder.
#[derive(Debug, Clone)]
pub struct RawImapMessage {
    pub uid: u32,
    pub raw_rfc822: Vec<u8>,
}

/// Incremental fetch result returned by an [`ImapSource`].
#[derive(Debug, Clone)]
pub struct ImapFetchBatch {
    pub uidvalidity: u32,
    pub messages: Vec<RawImapMessage>,
}

/// Parsed fields from an inbound RFC 5322 broker reply.
#[derive(Debug, Clone)]
pub struct ParsedInboundEmail {
    pub message_id: Option<String>,
    pub in_reply_to: Option<String>,
    pub references: Vec<String>,
    pub from_address: String,
    pub to_addresses: Vec<String>,
    pub subject: String,
    pub body_text: String,
    pub received_at: DateTime<Utc>,
}

/// Parse raw RFC 5322 bytes using `mail-parser`, falling back cleanly to HTML body if plain-text is absent.
pub fn parse_raw_email(raw: &[u8]) -> ParsedInboundEmail {
    let Some(parsed) = MessageParser::default().parse(raw) else {
        return ParsedInboundEmail {
            message_id: None,
            in_reply_to: None,
            references: Vec::new(),
            from_address: "unknown@invalid".into(),
            to_addresses: Vec::new(),
            subject: "(unparseable message)".into(),
            body_text: String::from_utf8_lossy(raw).into_owned(),
            received_at: Utc::now(),
        };
    };

    let from_address = parsed
        .from()
        .and_then(|addrs| addrs.first())
        .and_then(|a| a.address())
        .unwrap_or("unknown@invalid")
        .to_ascii_lowercase();

    let mut to_addresses = Vec::new();
    if let Some(to_list) = parsed.to() {
        for addr in to_list.iter() {
            if let Some(a) = addr.address() {
                to_addresses.push(a.to_ascii_lowercase());
            }
        }
    }
    if let Some(cc_list) = parsed.cc() {
        for addr in cc_list.iter() {
            if let Some(a) = addr.address() {
                to_addresses.push(a.to_ascii_lowercase());
            }
        }
    }

    let message_id = parsed.message_id().map(|s| format!("<{s}>"));
    let in_reply_to = extract_header_ids(parsed.in_reply_to()).into_iter().next();
    let references = extract_header_ids(parsed.references());
    let subject = parsed.subject().unwrap_or("(no subject)").to_string();

    let mut body_text = if let Some(text) = parsed.body_text(0) {
        text.into_owned()
    } else if let Some(html) = parsed.body_html(0) {
        html_to_readable_text(&html)
    } else {
        String::new()
    };

    // mail-parser's body_text() auto-strips HTML anchor hrefs on HTML-only messages.
    // Preserve any href URLs from body_html(0) so verification links are never lost.
    if let Some(html) = parsed.body_html(0) {
        for url in extract_html_hrefs(&html) {
            if !body_text.contains(&url) {
                if !body_text.ends_with('\n') && !body_text.is_empty() {
                    body_text.push('\n');
                }
                body_text.push_str(&url);
            }
        }
    }

    let received_at = parsed
        .date()
        .and_then(|d| DateTime::from_timestamp(d.to_timestamp(), 0))
        .unwrap_or_else(Utc::now);

    ParsedInboundEmail {
        message_id,
        in_reply_to,
        references,
        from_address,
        to_addresses,
        subject,
        body_text,
        received_at,
    }
}

fn extract_header_ids(val: &HeaderValue<'_>) -> Vec<String> {
    match val {
        HeaderValue::Text(s) => vec![normalize_msg_id(s)],
        HeaderValue::TextList(list) => list.iter().map(|s| normalize_msg_id(s)).collect(),
        _ => Vec::new(),
    }
}

fn normalize_msg_id(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches(['<', '>']);
    format!("<{trimmed}>")
}

/// Extract HTTP/HTTPS `href` targets from HTML tags so verification buttons/links are preserved.
fn extract_html_hrefs(html: &str) -> Vec<String> {
    let mut urls = Vec::new();
    let lower = html.to_ascii_lowercase();
    let mut cursor = 0usize;
    while let Some(rel_pos) = lower[cursor..].find("href=") {
        let val_start = cursor + rel_pos + 5;
        let rest = &html[val_start..];
        let trimmed = rest.trim_start();
        let url = if let Some(after_q) = trimmed.strip_prefix('"') {
            after_q.split('"').next().unwrap_or("")
        } else if let Some(after_q) = trimmed.strip_prefix('\'') {
            after_q.split('\'').next().unwrap_or("")
        } else {
            trimmed.split([' ', '\t', '\r', '\n', '>']).next().unwrap_or("")
        };
        if (url.starts_with("http://") || url.starts_with("https://"))
            && !urls.iter().any(|u| u == url)
        {
            urls.push(url.to_string());
        }
        cursor = val_start;
    }
    urls
}

/// Lightweight HTML-to-text converter used if no plain-text body is returned.
fn html_to_readable_text(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut in_tag = false;
    let mut tag_buf = String::new();
    for ch in html.chars() {
        match ch {
            '<' => {
                in_tag = true;
                tag_buf.clear();
            }
            '>' => {
                in_tag = false;
                let lower = tag_buf.to_ascii_lowercase();
                if lower.starts_with("br") || lower.starts_with("/p") || lower.starts_with("/div") {
                    out.push('\n');
                }
            }
            _ if in_tag => tag_buf.push(ch),
            _ => out.push(ch),
        }
    }
    out
}

/// Extract broker ID from Gmail plus-addressed recipient `user+enk-<broker_id>@gmail.com`.
pub fn extract_plus_tag_broker_id(to_addresses: &[String]) -> Option<String> {
    for addr in to_addresses {
        if let Some((local, _)) = addr.split_once('@') {
            if let Some((_, tag)) = local.split_once("+enk-") {
                let clean = tag.trim().to_ascii_lowercase();
                if !clean.is_empty() {
                    return Some(clean);
                }
            }
        }
    }
    None
}

fn sender_domain_of(email: &str) -> Option<String> {
    email
        .split_once('@')
        .map(|(_, d)| d.trim().to_ascii_lowercase())
        .filter(|d| d.contains('.'))
}

/// Abstraction over IMAP fetching so Gmail IMAPS and mock test suites share one sync pipeline.
#[async_trait]
pub trait ImapSource: Send + Sync {
    async fn fetch_new_messages(
        &self,
        mailbox: &MailboxConfig,
        folder: &str,
        previous_cursor: Option<&ImapCursor>,
        limit: usize,
    ) -> Result<ImapFetchBatch, MailError>;
}

/// Production Gmail IMAPS source (`imap.gmail.com:993`) using pure-Rust `tokio-rustls`.
#[derive(Debug, Default, Clone)]
pub struct GmailImapSource;

#[async_trait]
impl ImapSource for GmailImapSource {
    async fn fetch_new_messages(
        &self,
        mailbox: &MailboxConfig,
        folder: &str,
        previous_cursor: Option<&ImapCursor>,
        limit: usize,
    ) -> Result<ImapFetchBatch, MailError> {
        let password = match &mailbox.auth {
            AuthMechanism::AppPassword { secret } => secret.clone(),
            AuthMechanism::XOAuth2 { .. } => {
                return Err(MailError::UnsupportedAuth(
                    "XOAuth2 IMAP support is planned for a future milestone; use a Gmail App Password for now"
                        .into(),
                ));
            }
        };

        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        // Intentionally use `ring` to keep Proxmox LXC builds lightweight without aws-lc-sys.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls_config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| MailError::Imap(format!("TLS config error: {e}")))?
            .with_root_certificates(root_store)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(tls_config));

        let tcp = TcpStream::connect((mailbox.imap_host.as_str(), mailbox.imap_port))
            .await
            .map_err(|e| {
                MailError::Imap(format!(
                    "failed to connect to {}:{}: {e}",
                    mailbox.imap_host, mailbox.imap_port
                ))
            })?;

        let server_name = rustls::pki_types::ServerName::try_from(mailbox.imap_host.clone())
            .map_err(|e| MailError::Imap(format!("invalid IMAP hostname: {e}")))?;

        let tls_stream = connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| MailError::Imap(format!("IMAP TLS handshake failed: {e}")))?;

        let client = async_imap::Client::new(tls_stream);
        let mut session = client
            .login(&mailbox.email_address, &password)
            .await
            .map_err(|(e, _)| MailError::Imap(format!("IMAP login failed: {e}")))?;

        let mbox_meta = session
            .select(folder)
            .await
            .map_err(|e| MailError::Imap(format!("IMAP SELECT `{folder}` failed: {e}")))?;

        let uidvalidity = mbox_meta.uid_validity.unwrap_or(0);
        let start_uid = match previous_cursor {
            Some(c) if c.uidvalidity == uidvalidity => c.last_uid.saturating_add(1),
            _ => 1,
        };

        // Search UIDs >= start_uid, then fetch up to `limit` newest messages.
        let search_query = format!("UID {start_uid}:*");
        let uid_set = session
            .uid_search(&search_query)
            .await
            .map_err(|e| MailError::Imap(format!("IMAP UID SEARCH failed: {e}")))?;

        let mut uids: Vec<u32> = uid_set.into_iter().filter(|&u| u >= start_uid).collect();
        uids.sort_unstable();
        if uids.len() > limit {
            let skip = uids.len() - limit;
            uids = uids.into_iter().skip(skip).collect();
        }

        let mut messages = Vec::new();
        if !uids.is_empty() {
            let seq = uids
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(",");
            let stream = session
                .uid_fetch(&seq, "(UID BODY.PEEK[])")
                .await
                .map_err(|e| MailError::Imap(format!("IMAP UID FETCH failed: {e}")))?;

            let fetched: Vec<_> = stream
                .try_collect()
                .await
                .map_err(|e| MailError::Imap(format!("IMAP fetch stream error: {e}")))?;

            for item in fetched {
                if let (Some(uid), Some(body)) = (item.uid, item.body()) {
                    messages.push(RawImapMessage {
                        uid,
                        raw_rfc822: body.to_vec(),
                    });
                }
            }
            messages.sort_by_key(|m| m.uid);
        }

        let _ = session.logout().await;

        Ok(ImapFetchBatch {
            uidvalidity,
            messages,
        })
    }
}

#[derive(Debug, Clone)]
pub struct PollOptions {
    pub folder: String,
    pub max_messages: usize,
    /// Minimum classification confidence required to automatically transition a matched request.
    pub auto_apply_threshold: f32,
    /// Rule-based confidence threshold below which an optional LLM fallback is invoked.
    pub llm_fallback_threshold: f32,
}

impl Default for PollOptions {
    fn default() -> Self {
        Self {
            folder: "INBOX".into(),
            max_messages: 50,
            auto_apply_threshold: 0.80,
            llm_fallback_threshold: 0.75,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PollItemSummary {
    pub imap_uid: u32,
    pub from_address: String,
    pub subject: String,
    pub matched_reference_code: Option<String>,
    pub matched_broker_id: Option<String>,
    pub classification: ReplyClassification,
    pub confidence: f32,
    pub classifier_name: String,
    pub extracted_links: Vec<String>,
    pub transitioned: bool,
    pub summary: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PollReport {
    pub mailbox_email: String,
    pub folder: String,
    pub fetched_count: usize,
    pub skipped_already_seen: usize,
    pub processed: Vec<PollItemSummary>,
}

impl PollReport {
    pub fn matched_count(&self) -> usize {
        self.processed
            .iter()
            .filter(|p| p.matched_reference_code.is_some())
            .count()
    }

    pub fn transitioned_count(&self) -> usize {
        self.processed.iter().filter(|p| p.transitioned).count()
    }
}

/// Polls an [`ImapSource`], matches inbound replies to open requests, classifies them
/// (rules first, optional PII-scrubbed LLM fallback), and updates the encrypted vault.
pub struct ReplySyncEngine {
    source: Arc<dyn ImapSource>,
    llm_fallback: Option<Arc<dyn ReplyClassifier>>,
}

impl ReplySyncEngine {
    pub fn new(
        source: Arc<dyn ImapSource>,
        llm_fallback: Option<Arc<dyn ReplyClassifier>>,
    ) -> Self {
        Self {
            source,
            llm_fallback,
        }
    }

    pub fn gmail(llm_fallback: Option<Arc<dyn ReplyClassifier>>) -> Self {
        Self::new(Arc::new(GmailImapSource), llm_fallback)
    }

    pub async fn poll_mailbox(
        &self,
        vault: &mut Vault,
        mailbox_id: Uuid,
        options: &PollOptions,
    ) -> Result<PollReport, MailError> {
        let mailbox = vault
            .get_mailbox(mailbox_id)?
            .ok_or(MailError::MailboxNotFound(mailbox_id))?;

        let prev_cursor = vault.get_imap_cursor(mailbox.id, &options.folder)?;
        let batch = self
            .source
            .fetch_new_messages(
                &mailbox,
                &options.folder,
                prev_cursor.as_ref(),
                options.max_messages,
            )
            .await?;

        let mut report = PollReport {
            mailbox_email: mailbox.email_address.clone(),
            folder: options.folder.clone(),
            fetched_count: batch.messages.len(),
            skipped_already_seen: 0,
            processed: Vec::new(),
        };

        let mut max_uid = prev_cursor
            .as_ref()
            .filter(|c| c.uidvalidity == batch.uidvalidity)
            .map(|c| c.last_uid)
            .unwrap_or(0);

        for raw_msg in batch.messages {
            if raw_msg.uid > max_uid {
                max_uid = raw_msg.uid;
            }
            if vault.has_received_reply_uid(mailbox.id, batch.uidvalidity, raw_msg.uid)? {
                report.skipped_already_seen += 1;
                continue;
            }

            let parsed = parse_raw_email(&raw_msg.raw_rfc822);
            let incoming = IncomingReply {
                from: parsed.from_address.clone(),
                subject: parsed.subject.clone(),
                body_text: parsed.body_text.clone(),
                headers_summary: parsed.in_reply_to.clone(),
            };

            // Preliminary match to load profile-specific PII redaction terms if LLM fallback triggers.
            let matched = match_reply_to_request(vault, &parsed, None)?;
            let redactor = matched
                .as_ref()
                .and_then(|req| vault.get_profile(req.profile_id).ok().flatten())
                .map(|p| PiiRedactor::from_profile(&p))
                .unwrap_or_else(PiiRedactor::new);

            let classifier = match &self.llm_fallback {
                Some(llm) => CompositeClassifier::with_llm_fallback(
                    llm.clone(),
                    options.llm_fallback_threshold,
                    redactor,
                ),
                None => CompositeClassifier::rules_only(),
            };

            let clf_res = classifier.classify(&incoming).await?;

            // Retry match if the classifier extracted an `ENK-XXXXXXXX` token from the body/subject.
            let matched = match matched {
                Some(req) => Some(req),
                None => match_reply_to_request(vault, &parsed, clf_res.reference_code.as_deref())?,
            };

            let auto_status = if clf_res.confidence >= options.auto_apply_threshold {
                clf_res.classification.suggested_status()
            } else {
                None
            };

            let classification_str = classification_as_str(clf_res.classification).to_string();
            let raw_eml = String::from_utf8_lossy(&raw_msg.raw_rfc822).into_owned();
            let stored = ReceivedReply {
                id: Uuid::new_v4(),
                mailbox_id: mailbox.id,
                uidvalidity: batch.uidvalidity,
                imap_uid: raw_msg.uid,
                message_id: parsed.message_id,
                in_reply_to: parsed.in_reply_to,
                from_address: parsed.from_address.clone(),
                to_address: parsed.to_addresses.first().cloned(),
                subject: parsed.subject.clone(),
                body_text: parsed.body_text,
                raw_eml,
                matched_request_id: matched.as_ref().map(|r| r.id),
                matched_reference_code: matched.as_ref().map(|r| r.reference_code.clone()),
                matched_broker_id: matched.as_ref().map(|r| r.broker_id.clone()),
                classification: classification_str,
                confidence: clf_res.confidence,
                classifier_name: clf_res.classifier_name.clone(),
                extracted_links: clf_res.extracted_links.clone(),
                summary: clf_res.summary.clone(),
                received_at: parsed.received_at,
                processed_at: Utc::now(),
            };

            let transitioned = vault.record_received_reply(&stored, auto_status)?;
            report.processed.push(PollItemSummary {
                imap_uid: raw_msg.uid,
                from_address: parsed.from_address,
                subject: parsed.subject,
                matched_reference_code: stored.matched_reference_code,
                matched_broker_id: stored.matched_broker_id,
                classification: clf_res.classification,
                confidence: clf_res.confidence,
                classifier_name: clf_res.classifier_name,
                extracted_links: clf_res.extracted_links,
                transitioned,
                summary: clf_res.summary,
            });
        }

        vault.upsert_imap_cursor(&ImapCursor {
            mailbox_id: mailbox.id,
            folder: options.folder.clone(),
            uidvalidity: batch.uidvalidity,
            last_uid: max_uid,
            updated_at: Utc::now(),
        })?;

        Ok(report)
    }
}

/// 4-level matching cascade tying broker replies back to the right `RemovalRequest`:
/// 1. `In-Reply-To` / `References` matching an archived `sent_messages.message_id`
/// 2. Explicit `ENK-XXXXXXXX` reference code
/// 3. Gmail plus-addressed recipient `user+enk-<broker_id>@gmail.com`
/// 4. Sender domain matching a broker's registered domain
fn match_reply_to_request(
    vault: &Vault,
    parsed: &ParsedInboundEmail,
    extracted_ref: Option<&str>,
) -> Result<Option<enkryptos_core::RemovalRequest>, MailError> {
    if let Some(in_reply_to) = &parsed.in_reply_to {
        if let Some(req) = vault.find_request_by_sent_message_id(in_reply_to)? {
            return Ok(Some(req));
        }
    }
    for msg_id in &parsed.references {
        if let Some(req) = vault.find_request_by_sent_message_id(msg_id)? {
            return Ok(Some(req));
        }
    }
    if let Some(ref_code) = extracted_ref {
        if let Some(req) = vault.find_request_by_reference(ref_code)? {
            return Ok(Some(req));
        }
    }
    let plus_broker = extract_plus_tag_broker_id(&parsed.to_addresses);
    let sender_domain = sender_domain_of(&parsed.from_address);
    Ok(vault.find_request_by_broker_id_or_domain(
        plus_broker.as_deref(),
        sender_domain.as_deref(),
    )?)
}

fn classification_as_str(c: ReplyClassification) -> &'static str {
    match c {
        ReplyClassification::Removed => "removed",
        ReplyClassification::NoRecord => "no_record",
        ReplyClassification::VerificationNeeded => "verification_needed",
        ReplyClassification::InProgress => "in_progress",
        ReplyClassification::JurisdictionRestricted => "jurisdiction_restricted",
        ReplyClassification::Bounced => "bounced",
        ReplyClassification::NeedsHumanReview => "needs_human_review",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DispatchEngine, DispatchOptions, MailTransport, PreparedEmail};
    use enkryptos_core::{
        Address, Broker, BrokerCategory, BrokerChannel, ClassificationResult, ClassifierError,
        Jurisdiction, PiiField, Profile, RequestStatus, RequiredFields, Tier,
    };
    use std::sync::Mutex;
    use tempfile::tempdir;

    struct NoopTransport;

    #[async_trait]
    impl MailTransport for NoopTransport {
        async fn send(
            &self,
            _mailbox: &MailboxConfig,
            _email: &PreparedEmail,
        ) -> Result<(), MailError> {
            Ok(())
        }
    }

    struct MockImapSource {
        batch: ImapFetchBatch,
    }

    #[async_trait]
    impl ImapSource for MockImapSource {
        async fn fetch_new_messages(
            &self,
            _mailbox: &MailboxConfig,
            _folder: &str,
            _previous_cursor: Option<&ImapCursor>,
            _limit: usize,
        ) -> Result<ImapFetchBatch, MailError> {
            Ok(self.batch.clone())
        }
    }

    struct CapturingMockLlm {
        seen_bodies: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl ReplyClassifier for CapturingMockLlm {
        fn name(&self) -> &'static str {
            "mock_ollama"
        }

        async fn classify(
            &self,
            reply: &IncomingReply,
        ) -> Result<ClassificationResult, ClassifierError> {
            self.seen_bodies
                .lock()
                .unwrap()
                .push(reply.body_text.clone());
            Ok(ClassificationResult {
                classification: ReplyClassification::Removed,
                confidence: 0.90,
                extracted_links: vec![],
                reference_code: None,
                summary: "LLM confirmed broker removed consumer data".into(),
                classifier_name: "llm:mock_ollama".into(),
            })
        }
    }

    #[tokio::test]
    async fn polls_matches_classifies_transitions_and_scrubs_pii_for_llm() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("vault.db");
        let mut vault = Vault::init(&db_path, "test-pass").unwrap();

        let mailbox = MailboxConfig::gmail_app_password(
            "Family Gmail",
            "family@gmail.com",
            "app-pass",
            20,
        );
        vault.upsert_mailbox(&mailbox).unwrap();

        let profile = Profile {
            id: Uuid::new_v4(),
            full_name: "Taylor Secretname".into(),
            aliases: vec![],
            emails: vec!["family@gmail.com".into()],
            phones: vec!["212-555-0188".into()],
            addresses: vec![Address {
                street: Some("101 Hidden Ave".into()),
                city: "New York".into(),
                state: "NY".into(),
                postal_code: "10001".into(),
                country: "US".into(),
                is_current: true,
            }],
            jurisdiction: Jurisdiction::UsNewYork,
            is_minor: false,
            default_mailbox_id: Some(mailbox.id),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        vault.upsert_profile(&profile).unwrap();

        let brokers = vec![
            Broker {
                id: "acxiom".into(),
                name: "Acxiom LLC".into(),
                domain: "acxiom.com".into(),
                tier: Tier::Tier2RegisteredMinimal,
                category: BrokerCategory::MarketingAggregator,
                channels: vec![BrokerChannel::Email {
                    address: "privacy@acxiom.com".into(),
                }],
                required_fields: RequiredFields {
                    initial: vec![PiiField::FullName, PiiField::Email, PiiField::State],
                    verification: vec![],
                },
                verification_methods: vec![],
                honors_non_statutory_us: true,
                expected_sla_days: 45,
                recheck_days: 180,
                sources: vec!["test".into()],
                notes: None,
            },
            Broker {
                id: "epsilon".into(),
                name: "Epsilon".into(),
                domain: "epsilon.com".into(),
                tier: Tier::Tier2RegisteredMinimal,
                category: BrokerCategory::MarketingAggregator,
                channels: vec![BrokerChannel::Email {
                    address: "privacy@epsilon.com".into(),
                }],
                required_fields: RequiredFields {
                    initial: vec![PiiField::FullName, PiiField::Email, PiiField::State],
                    verification: vec![],
                },
                verification_methods: vec![],
                honors_non_statutory_us: true,
                expected_sla_days: 45,
                recheck_days: 180,
                sources: vec!["test".into()],
                notes: None,
            },
        ];
        vault.upsert_brokers(&brokers).unwrap();
        vault
            .queue_requests_for_tier(profile.id, Tier::Tier2RegisteredMinimal)
            .unwrap();

        // Dispatch both so sent_messages contains their Message-IDs and status is Sent.
        let dispatcher = DispatchEngine::new(Arc::new(NoopTransport));
        dispatcher
            .dispatch_queued_for_profile(
                &mut vault,
                profile.id,
                Some(mailbox.id),
                &DispatchOptions {
                    dry_run: false,
                    max_batch: 10,
                    min_delay_ms: 0,
                    max_delay_ms: 0,
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        let sent = vault.list_sent_messages(None).unwrap();
        let acxiom_msg = sent.iter().find(|m| m.broker_id == "acxiom").unwrap();

        // Reply 1: matches via In-Reply-To, has HTML verification link -> VerificationNeeded (rule-based)
        let raw_verify = format!(
            "From: privacy@onetrust-portal.example\r\n\
             To: family+enk-acxiom@gmail.com\r\n\
             Subject: Action required: confirm your request\r\n\
             In-Reply-To: {}\r\n\
             Content-Type: text/html; charset=utf-8\r\n\r\n\
             <p>Please click the link to confirm your email: <a href=\"https://privacy.acxiom.com/confirm?id=999\">Confirm</a></p>",
            acxiom_msg.message_id
        );

        // Reply 2: matches via Gmail plus-tag `family+enk-epsilon@gmail.com`, ambiguous prose -> triggers LLM fallback with PII redacted!
        let raw_ambiguous = "From: agent@epsilon-desk.example\r\n\
             To: family+enk-epsilon@gmail.com\r\n\
             Subject: Following up\r\n\
             Content-Type: text/plain; charset=utf-8\r\n\r\n\
             Hi Taylor Secretname (family@gmail.com, 212-555-0188), everything on our end is wrapped up and done for you today.";

        let mock_source = Arc::new(MockImapSource {
            batch: ImapFetchBatch {
                uidvalidity: 42,
                messages: vec![
                    RawImapMessage {
                        uid: 101,
                        raw_rfc822: raw_verify.into_bytes(),
                    },
                    RawImapMessage {
                        uid: 102,
                        raw_rfc822: raw_ambiguous.as_bytes().to_vec(),
                    },
                ],
            },
        });
        let mock_llm = Arc::new(CapturingMockLlm {
            seen_bodies: Mutex::new(Vec::new()),
        });

        let sync = ReplySyncEngine::new(mock_source.clone(), Some(mock_llm.clone()));
        let report = sync
            .poll_mailbox(&mut vault, mailbox.id, &PollOptions::default())
            .await
            .unwrap();

        assert_eq!(report.fetched_count, 2);
        assert_eq!(report.matched_count(), 2);
        assert_eq!(report.transitioned_count(), 2);

        // Verify Acxiom transitioned to VerificationNeeded with extracted confirmation URL.
        let reqs = vault.list_requests(Some(profile.id), None).unwrap();
        let acxiom_req = reqs.iter().find(|r| r.broker_id == "acxiom").unwrap();
        assert_eq!(acxiom_req.status, RequestStatus::VerificationNeeded);

        // Verify Epsilon transitioned to Removed via LLM fallback, and PII was scrubbed before LLM saw it!
        let epsilon_req = reqs.iter().find(|r| r.broker_id == "epsilon").unwrap();
        assert_eq!(epsilon_req.status, RequestStatus::Removed);

        {
            let llm_inputs = mock_llm.seen_bodies.lock().unwrap();
            assert_eq!(llm_inputs.len(), 1);
            assert!(!llm_inputs[0].contains("Taylor Secretname"));
            assert!(!llm_inputs[0].contains("family@gmail.com"));
            assert!(!llm_inputs[0].contains("212-555-0188"));
        }

        // Verify verification links persisted in received_replies.
        let verify_replies = vault
            .list_received_replies(Some("verification_needed"), 10)
            .unwrap();
        assert_eq!(verify_replies.len(), 1);
        assert_eq!(
            verify_replies[0].extracted_links,
            vec!["https://privacy.acxiom.com/confirm?id=999"]
        );

        // Re-polling the same UIDs must be 100% idempotent.
        let report2 = sync
            .poll_mailbox(&mut vault, mailbox.id, &PollOptions::default())
            .await
            .unwrap();
        assert_eq!(report2.skipped_already_seen, 2);
        assert_eq!(report2.processed.len(), 0);
    }
}
