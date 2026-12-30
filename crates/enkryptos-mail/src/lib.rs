use async_trait::async_trait;
use chrono::{DateTime, Utc};
use enkryptos_core::{
    AuthMechanism, Broker, MailboxConfig, Profile, RemovalRequest, RequestStatus,
};
use enkryptos_templates::{DisclosureStage, RenderedEmail, TemplateEngine, TemplateError};
use enkryptos_vault::{SentMessage, Vault, VaultError};
use lettre::message::{Mailbox, header::ContentType};
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use uuid::Uuid;

pub mod imap;
pub mod scheduler;

pub use imap::{
    GmailImapSource, ImapFetchBatch, ImapSource, ParsedInboundEmail, PollItemSummary, PollOptions,
    PollReport, RawImapMessage, ReplySyncEngine, parse_raw_email,
};
pub use scheduler::{SchedulerConfig, SchedulerTickReport, run_scheduler_tick};

#[derive(Debug, Error)]
pub enum MailError {
    #[error("vault error: {0}")]
    Vault(#[from] VaultError),
    #[error("template error: {0}")]
    Template(#[from] TemplateError),
    #[error("invalid email address `{address}`: {reason}")]
    InvalidAddress { address: String, reason: String },
    #[error("failed to construct RFC 5322 message: {0}")]
    MessageBuild(String),
    #[error("SMTP transport error: {0}")]
    Smtp(String),
    #[error("IMAP transport error: {0}")]
    Imap(String),
    #[error("classifier error: {0}")]
    Classifier(#[from] enkryptos_core::ClassifierError),
    #[error("unsupported mailbox auth mechanism: {0}")]
    UnsupportedAuth(String),
    #[error("no mailbox configured or assigned to profile {0}")]
    NoMailboxAssigned(Uuid),
    #[error("mailbox not found: {0}")]
    MailboxNotFound(Uuid),
    #[error("profile not found: {0}")]
    ProfileNotFound(Uuid),
    #[error("request `{reference_code}` is in status `{current}` (expected {expected})")]
    InvalidRequestState {
        reference_code: String,
        current: RequestStatus,
        expected: &'static str,
    },
    #[error("I/O error writing dry-run preview: {0}")]
    Io(#[from] std::io::Error),
}

/// Fully built RFC 5322 email ready for dry-run inspection or live SMTP transmission.
#[derive(Debug, Clone)]
pub struct PreparedEmail {
    pub request_id: Uuid,
    pub reference_code: String,
    pub broker_id: String,
    pub broker_name: String,
    pub message_id: String,
    pub from_address: String,
    pub reply_to_address: String,
    pub recipient_email: String,
    pub subject: String,
    pub body_text: String,
    pub template_key: String,
    pub disclosure_stage: DisclosureStage,
    pub disclosed_fields: Vec<String>,
    pub raw_eml: String,
    pub(crate) lettre_message: Message,
}

/// Construct a deterministic, plus-addressed RFC 5322 email from a rendered template.
pub fn build_prepared_email(
    mailbox: &MailboxConfig,
    profile: &Profile,
    broker: &Broker,
    request: &RemovalRequest,
    recipient_email: &str,
    rendered: &RenderedEmail,
) -> Result<PreparedEmail, MailError> {
    let from_mb: Mailbox =
        format!("{} <{}>", sanitize_display_name(&profile.full_name), mailbox.email_address)
            .parse()
            .map_err(|e: lettre::address::AddressError| MailError::InvalidAddress {
                address: mailbox.email_address.clone(),
                reason: e.to_string(),
            })?;

    let to_mb: Mailbox = recipient_email
        .parse()
        .map_err(|e: lettre::address::AddressError| MailError::InvalidAddress {
            address: recipient_email.to_string(),
            reason: e.to_string(),
        })?;

    let reply_to_addr = compute_reply_to(&mailbox.email_address, &broker.id, mailbox.use_plus_addressing);
    let reply_to_mb: Mailbox =
        reply_to_addr
            .parse()
            .map_err(|e: lettre::address::AddressError| MailError::InvalidAddress {
                address: reply_to_addr.clone(),
                reason: e.to_string(),
            })?;

    let sender_domain = mailbox
        .email_address
        .split_once('@')
        .map(|(_, d)| d)
        .unwrap_or("enkryptos.local");
    let message_id = format!(
        "<enk-{}-a{}@{}>",
        request.reference_code.to_ascii_lowercase(),
        request.attempt_count + 1,
        sender_domain
    );

    let lettre_message = Message::builder()
        .from(from_mb)
        .reply_to(reply_to_mb)
        .to(to_mb)
        .subject(&rendered.subject)
        .message_id(Some(message_id.clone()))
        .header(ContentType::TEXT_PLAIN)
        .body(rendered.body_text.clone())
        .map_err(|e| MailError::MessageBuild(e.to_string()))?;

    let raw_eml = String::from_utf8_lossy(&lettre_message.formatted()).into_owned();

    Ok(PreparedEmail {
        request_id: request.id,
        reference_code: request.reference_code.clone(),
        broker_id: broker.id.clone(),
        broker_name: broker.name.clone(),
        message_id,
        from_address: mailbox.email_address.clone(),
        reply_to_address: reply_to_addr,
        recipient_email: recipient_email.to_string(),
        subject: rendered.subject.clone(),
        body_text: rendered.body_text.clone(),
        template_key: rendered.template_key.clone(),
        disclosure_stage: rendered.disclosure_stage,
        disclosed_fields: rendered.disclosed_fields.clone(),
        raw_eml,
        lettre_message,
    })
}

fn sanitize_display_name(name: &str) -> String {
    name.chars()
        .filter(|c| !matches!(c, '"' | '<' | '>' | '\r' | '\n'))
        .collect::<String>()
        .trim()
        .to_string()
}

/// Generate Gmail-compatible plus-addressed Reply-To routing (e.g., `user+enk-acxiom@gmail.com`).
pub fn compute_reply_to(email: &str, broker_id: &str, use_plus_addressing: bool) -> String {
    if !use_plus_addressing {
        return email.to_string();
    }
    let Some((local, domain)) = email.split_once('@') else {
        return email.to_string();
    };
    let base_local = local.split('+').next().unwrap_or(local);
    let clean_tag: String = broker_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(24)
        .collect();
    if clean_tag.is_empty() {
        email.to_string()
    } else {
        format!("{base_local}+enk-{clean_tag}@{domain}")
    }
}

/// Abstraction over SMTP delivery so live Gmail sends, dry-runs, and tests share one pipeline.
#[async_trait]
pub trait MailTransport: Send + Sync {
    async fn send(&self, mailbox: &MailboxConfig, email: &PreparedEmail) -> Result<(), MailError>;
}

/// Production Gmail / STARTTLS SMTP transport using pure-Rust `rustls`.
#[derive(Debug, Default, Clone)]
pub struct GmailSmtpTransport;

#[async_trait]
impl MailTransport for GmailSmtpTransport {
    async fn send(&self, mailbox: &MailboxConfig, email: &PreparedEmail) -> Result<(), MailError> {
        let password = match &mailbox.auth {
            AuthMechanism::AppPassword { secret } => secret.clone(),
            AuthMechanism::XOAuth2 { .. } => {
                return Err(MailError::UnsupportedAuth(
                    "XOAuth2 SMTP support is planned for a future milestone; use a Gmail App Password for now"
                        .into(),
                ));
            }
        };

        let creds = Credentials::new(mailbox.email_address.clone(), password);
        let mailer: AsyncSmtpTransport<Tokio1Executor> =
            AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&mailbox.smtp_host)
                .map_err(|e| MailError::Smtp(e.to_string()))?
                .port(mailbox.smtp_port)
                .credentials(creds)
                .timeout(Some(Duration::from_secs(30)))
                .build();

        mailer
            .send(email.lettre_message.clone())
            .await
            .map_err(|e| MailError::Smtp(e.to_string()))?;

        Ok(())
    }
}

/// No-op transport used in `--dry-run` mode; never opens any network connection.
#[derive(Debug, Default, Clone)]
pub struct DryRunTransport;

#[async_trait]
impl MailTransport for DryRunTransport {
    async fn send(&self, _mailbox: &MailboxConfig, _email: &PreparedEmail) -> Result<(), MailError> {
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct DispatchOptions {
    /// When true, renders and previews emails without sending or modifying vault request state.
    pub dry_run: bool,
    /// Maximum emails to process in this invocation.
    pub max_batch: usize,
    pub disclosure_stage: DisclosureStage,
    /// Jittered delay range (in milliseconds) between live SMTP sends.
    pub min_delay_ms: u64,
    pub max_delay_ms: u64,
    /// Optional directory where dry-run `.eml` previews are written for review.
    pub preview_out_dir: Option<PathBuf>,
    /// Also dispatch `overdue` requests as follow-up emails (using the `follow_up` template).
    pub include_overdue_followups: bool,
    /// Follow-up SLA window (days) used when re-sending an `overdue` request.
    pub follow_up_sla_days: Option<u16>,
}

impl Default for DispatchOptions {
    fn default() -> Self {
        Self {
            dry_run: true,
            max_batch: 10,
            disclosure_stage: DisclosureStage::Initial,
            min_delay_ms: 3_000,
            max_delay_ms: 8_000,
            preview_out_dir: None,
            include_overdue_followups: false,
            follow_up_sla_days: Some(15),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum DispatchItemOutcome {
    Sent {
        reference_code: String,
        broker_id: String,
        recipient_email: String,
        message_id: String,
        template_key: String,
        disclosed_fields: Vec<String>,
    },
    DryRunPreview {
        reference_code: String,
        broker_id: String,
        recipient_email: String,
        reply_to: String,
        subject: String,
        template_key: String,
        disclosed_fields: Vec<String>,
        body_text: String,
        preview_file: Option<PathBuf>,
    },
    SkippedWebFormOnly {
        reference_code: String,
        broker_id: String,
        web_form_url: Option<String>,
    },
    SkippedDailyCapReached {
        reference_code: String,
        broker_id: String,
    },
    Failed {
        reference_code: String,
        broker_id: String,
        error: String,
    },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DispatchReport {
    pub dry_run: bool,
    pub mailbox_email: String,
    pub daily_limit: u16,
    pub sent_in_last_24h_before: usize,
    pub items: Vec<DispatchItemOutcome>,
}

impl DispatchReport {
    pub fn sent_count(&self) -> usize {
        self.items
            .iter()
            .filter(|i| matches!(i, DispatchItemOutcome::Sent { .. }))
            .count()
    }

    pub fn preview_count(&self) -> usize {
        self.items
            .iter()
            .filter(|i| matches!(i, DispatchItemOutcome::DryRunPreview { .. }))
            .count()
    }

    pub fn skipped_web_only_count(&self) -> usize {
        self.items
            .iter()
            .filter(|i| matches!(i, DispatchItemOutcome::SkippedWebFormOnly { .. }))
            .count()
    }

    pub fn skipped_cap_count(&self) -> usize {
        self.items
            .iter()
            .filter(|i| matches!(i, DispatchItemOutcome::SkippedDailyCapReached { .. }))
            .count()
    }
}

/// Orchestrates template rendering, rate-limit enforcement, SMTP delivery, and SQLCipher archiving.
pub struct DispatchEngine {
    templates: TemplateEngine,
    transport: Arc<dyn MailTransport>,
}

impl DispatchEngine {
    pub fn new(transport: Arc<dyn MailTransport>) -> Self {
        Self {
            templates: TemplateEngine::new(),
            transport,
        }
    }

    pub fn live_gmail() -> Self {
        Self::new(Arc::new(GmailSmtpTransport))
    }

    pub fn dry_run() -> Self {
        Self::new(Arc::new(DryRunTransport))
    }

    /// Process queued email-capable requests for `profile_id` with strict daily cap & jitter.
    pub async fn dispatch_queued_for_profile(
        &self,
        vault: &mut Vault,
        profile_id: Uuid,
        explicit_mailbox_id: Option<Uuid>,
        options: &DispatchOptions,
    ) -> Result<DispatchReport, MailError> {
        let profile = vault
            .get_profile(profile_id)?
            .ok_or(MailError::ProfileNotFound(profile_id))?;

        let mailbox = resolve_mailbox(vault, &profile, explicit_mailbox_id)?;
        let now: DateTime<Utc> = Utc::now();
        let sent_last_24h = vault.count_sent_last_24h_for_mailbox(mailbox.id, now)?;
        let mut remaining_daily_budget =
            usize::from(mailbox.daily_send_limit).saturating_sub(sent_last_24h);

        let mut candidates = vault.list_requests(Some(profile_id), Some(RequestStatus::Queued))?;
        if options.include_overdue_followups {
            candidates.extend(vault.list_requests(Some(profile_id), Some(RequestStatus::Overdue))?);
        }

        if let Some(dir) = &options.preview_out_dir {
            if options.dry_run {
                fs::create_dir_all(dir)?;
            }
        }

        let mut report = DispatchReport {
            dry_run: options.dry_run,
            mailbox_email: mailbox.email_address.clone(),
            daily_limit: mailbox.daily_send_limit,
            sent_in_last_24h_before: sent_last_24h,
            items: Vec::new(),
        };

        let mut processed_emails = 0usize;

        for req in candidates {
            if processed_emails >= options.max_batch {
                break;
            }
            let Some(broker) = vault.get_broker(&req.broker_id)? else {
                continue;
            };

            let Some(recipient_email) = broker.primary_email() else {
                report.items.push(DispatchItemOutcome::SkippedWebFormOnly {
                    reference_code: req.reference_code,
                    broker_id: broker.id.clone(),
                    web_form_url: broker.primary_web_form().map(str::to_string),
                });
                continue;
            };

            if remaining_daily_budget == 0 {
                report
                    .items
                    .push(DispatchItemOutcome::SkippedDailyCapReached {
                        reference_code: req.reference_code,
                        broker_id: broker.id,
                    });
                continue;
            }

            let rendered = self.templates.render_request(
                &profile,
                &broker,
                &req,
                options.disclosure_stage,
                Utc::now(),
            )?;

            let prepared =
                build_prepared_email(&mailbox, &profile, &broker, &req, recipient_email, &rendered)?;

            if options.dry_run {
                let preview_file = if let Some(dir) = &options.preview_out_dir {
                    let path = dir.join(format!("{}-{}.eml", req.reference_code, broker.id));
                    fs::write(&path, &prepared.raw_eml)?;
                    Some(path)
                } else {
                    None
                };

                report.items.push(DispatchItemOutcome::DryRunPreview {
                    reference_code: prepared.reference_code,
                    broker_id: prepared.broker_id,
                    recipient_email: prepared.recipient_email,
                    reply_to: prepared.reply_to_address,
                    subject: prepared.subject,
                    template_key: prepared.template_key,
                    disclosed_fields: prepared.disclosed_fields,
                    body_text: prepared.body_text,
                    preview_file,
                });
                processed_emails += 1;
                remaining_daily_budget = remaining_daily_budget.saturating_sub(1);
                continue;
            }

            // Live dispatch path: jitter between consecutive sends to protect Gmail reputation.
            if processed_emails > 0 && options.max_delay_ms > 0 {
                let low = options.min_delay_ms.min(options.max_delay_ms);
                let high = options.max_delay_ms.max(low);
                let delay_ms = if low == high {
                    low
                } else {
                    rand::thread_rng().gen_range(low..=high)
                };
                if delay_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                }
            }

            match self.transport.send(&mailbox, &prepared).await {
                Ok(()) => {
                    let sent_at = Utc::now();
                    let record = SentMessage {
                        id: Uuid::new_v4(),
                        request_id: req.id,
                        profile_id: profile.id,
                        broker_id: broker.id.clone(),
                        mailbox_id: mailbox.id,
                        message_id: prepared.message_id.clone(),
                        recipient_email: prepared.recipient_email.clone(),
                        subject: prepared.subject.clone(),
                        template_key: prepared.template_key.clone(),
                        disclosure_stage: prepared.disclosure_stage.as_str().to_string(),
                        raw_eml: prepared.raw_eml.clone(),
                        sent_at,
                    };
                    let sla_days = if req.status == RequestStatus::Overdue {
                        options
                            .follow_up_sla_days
                            .unwrap_or(broker.expected_sla_days)
                    } else {
                        broker.expected_sla_days
                    };
                    vault.record_dispatched_email(
                        &req.reference_code,
                        sla_days,
                        &record,
                    )?;
                    tracing::info!(
                        ref_code = %req.reference_code,
                        broker = %broker.id,
                        template = %prepared.template_key,
                        "dispatched deletion request email"
                    );
                    report.items.push(DispatchItemOutcome::Sent {
                        reference_code: prepared.reference_code,
                        broker_id: prepared.broker_id,
                        recipient_email: prepared.recipient_email,
                        message_id: prepared.message_id,
                        template_key: prepared.template_key,
                        disclosed_fields: prepared.disclosed_fields,
                    });
                    processed_emails += 1;
                    remaining_daily_budget = remaining_daily_budget.saturating_sub(1);
                }
                Err(err) => {
                    tracing::warn!(
                        ref_code = %req.reference_code,
                        broker = %broker.id,
                        error = %err,
                        "failed to send deletion request email"
                    );
                    report.items.push(DispatchItemOutcome::Failed {
                        reference_code: prepared.reference_code,
                        broker_id: prepared.broker_id,
                        error: err.to_string(),
                    });
                }
            }
        }

        Ok(report)
    }

    /// Preview or send a single request by reference code (used for verification-stage replies).
    pub async fn dispatch_single_request(
        &self,
        vault: &mut Vault,
        reference_code: &str,
        explicit_mailbox_id: Option<Uuid>,
        stage: DisclosureStage,
        dry_run: bool,
    ) -> Result<DispatchItemOutcome, MailError> {
        let req = vault
            .find_request_by_reference(reference_code)?
            .ok_or_else(|| VaultError::RecordNotFound(reference_code.to_string()))?;
        match stage {
            DisclosureStage::Verification => {
                if req.status != RequestStatus::VerificationNeeded {
                    return Err(MailError::InvalidRequestState {
                        reference_code: req.reference_code,
                        current: req.status,
                        expected: "verification_needed",
                    });
                }
            }
            DisclosureStage::Initial => {
                if !matches!(req.status, RequestStatus::Queued | RequestStatus::Overdue) {
                    return Err(MailError::InvalidRequestState {
                        reference_code: req.reference_code,
                        current: req.status,
                        expected: "queued or overdue",
                    });
                }
            }
        }
        let profile = vault
            .get_profile(req.profile_id)?
            .ok_or(MailError::ProfileNotFound(req.profile_id))?;
        let broker = vault
            .get_broker(&req.broker_id)?
            .ok_or_else(|| VaultError::RecordNotFound(req.broker_id.clone()))?;

        let Some(recipient_email) = broker.primary_email() else {
            return Ok(DispatchItemOutcome::SkippedWebFormOnly {
                reference_code: req.reference_code,
                broker_id: broker.id.clone(),
                web_form_url: broker.primary_web_form().map(str::to_string),
            });
        };

        let mailbox = resolve_mailbox(vault, &profile, explicit_mailbox_id)?;
        let now: DateTime<Utc> = Utc::now();
        let sent_last_24h = vault.count_sent_last_24h_for_mailbox(mailbox.id, now)?;
        if sent_last_24h >= usize::from(mailbox.daily_send_limit) {
            return Ok(DispatchItemOutcome::SkippedDailyCapReached {
                reference_code: req.reference_code,
                broker_id: broker.id,
            });
        }

        let rendered = self
            .templates
            .render_request(&profile, &broker, &req, stage, now)?;
        let prepared =
            build_prepared_email(&mailbox, &profile, &broker, &req, recipient_email, &rendered)?;

        if dry_run {
            return Ok(DispatchItemOutcome::DryRunPreview {
                reference_code: prepared.reference_code,
                broker_id: prepared.broker_id,
                recipient_email: prepared.recipient_email,
                reply_to: prepared.reply_to_address,
                subject: prepared.subject,
                template_key: prepared.template_key,
                disclosed_fields: prepared.disclosed_fields,
                body_text: prepared.body_text,
                preview_file: None,
            });
        }

        match self.transport.send(&mailbox, &prepared).await {
            Ok(()) => {
                let sent_at = Utc::now();
                let record = SentMessage {
                    id: Uuid::new_v4(),
                    request_id: req.id,
                    profile_id: profile.id,
                    broker_id: broker.id.clone(),
                    mailbox_id: mailbox.id,
                    message_id: prepared.message_id.clone(),
                    recipient_email: prepared.recipient_email.clone(),
                    subject: prepared.subject.clone(),
                    template_key: prepared.template_key.clone(),
                    disclosure_stage: prepared.disclosure_stage.as_str().to_string(),
                    raw_eml: prepared.raw_eml.clone(),
                    sent_at,
                };
                if req.status == RequestStatus::VerificationNeeded {
                    vault.record_verification_reply_email(
                        &req.reference_code,
                        broker.expected_sla_days,
                        &record,
                    )?;
                } else {
                    vault.record_dispatched_email(
                        &req.reference_code,
                        broker.expected_sla_days,
                        &record,
                    )?;
                }
                tracing::info!(
                    ref_code = %req.reference_code,
                    broker = %broker.id,
                    stage = %prepared.disclosure_stage.as_str(),
                    "dispatched single deletion/verification email"
                );
                Ok(DispatchItemOutcome::Sent {
                    reference_code: prepared.reference_code,
                    broker_id: prepared.broker_id,
                    recipient_email: prepared.recipient_email,
                    message_id: prepared.message_id,
                    template_key: prepared.template_key,
                    disclosed_fields: prepared.disclosed_fields,
                })
            }
            Err(err) => Ok(DispatchItemOutcome::Failed {
                reference_code: prepared.reference_code,
                broker_id: prepared.broker_id,
                error: err.to_string(),
            }),
        }
    }
}

fn resolve_mailbox(
    vault: &Vault,
    profile: &Profile,
    explicit_mailbox_id: Option<Uuid>,
) -> Result<MailboxConfig, MailError> {
    if let Some(mid) = explicit_mailbox_id.or(profile.default_mailbox_id) {
        return vault
            .get_mailbox(mid)?
            .ok_or(MailError::NoMailboxAssigned(profile.id));
    }
    let boxes = vault.list_mailboxes()?;
    if boxes.len() == 1 {
        Ok(boxes.into_iter().next().unwrap())
    } else {
        Err(MailError::NoMailboxAssigned(profile.id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use enkryptos_core::{
        Address, BrokerCategory, BrokerChannel, Jurisdiction, PiiField, RequiredFields, Tier,
    };
    use std::sync::Mutex;
    use tempfile::tempdir;

    #[derive(Default)]
    struct RecordingMockTransport {
        sent: Mutex<Vec<PreparedEmail>>,
    }

    #[async_trait]
    impl MailTransport for RecordingMockTransport {
        async fn send(
            &self,
            _mailbox: &MailboxConfig,
            email: &PreparedEmail,
        ) -> Result<(), MailError> {
            self.sent.lock().unwrap().push(email.clone());
            Ok(())
        }
    }

    fn setup_test_vault(daily_limit: u16) -> (tempfile::TempDir, Vault, Uuid, Uuid) {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("vault.db");
        let mut vault = Vault::init(&db_path, "test-pass").unwrap();

        let mailbox = MailboxConfig::gmail_app_password(
            "Family Gmail",
            "family.privacy@gmail.com",
            "fake-app-password",
            daily_limit,
        );
        vault.upsert_mailbox(&mailbox).unwrap();

        let profile = Profile {
            id: Uuid::new_v4(),
            full_name: "Jordan NY".into(),
            aliases: vec![],
            emails: vec!["family.privacy@gmail.com".into()],
            phones: vec!["917-555-0199".into()],
            addresses: vec![Address {
                street: Some("500 Private Lane".into()),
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
                    verification: vec![PiiField::StreetAddress],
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
                name: "Epsilon Data".into(),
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
            Broker {
                id: "web-only-site".into(),
                name: "Web Only Search".into(),
                domain: "webonly.example".into(),
                tier: Tier::Tier2RegisteredMinimal,
                category: BrokerCategory::PeopleSearch,
                channels: vec![BrokerChannel::WebForm {
                    url: "https://webonly.example/optout".into(),
                    notes: None,
                }],
                required_fields: RequiredFields {
                    initial: vec![PiiField::FullName],
                    verification: vec![],
                },
                verification_methods: vec![],
                honors_non_statutory_us: true,
                expected_sla_days: 14,
                recheck_days: 90,
                sources: vec!["test".into()],
                notes: None,
            },
        ];
        vault.upsert_brokers(&brokers).unwrap();
        vault
            .queue_requests_for_tier(profile.id, Tier::Tier2RegisteredMinimal)
            .unwrap();

        (dir, vault, profile.id, mailbox.id)
    }

    #[test]
    fn compute_reply_to_adds_gmail_plus_tag_cleanly() {
        assert_eq!(
            compute_reply_to("alice@gmail.com", "data-axle", true),
            "alice+enk-data-axle@gmail.com"
        );
        assert_eq!(
            compute_reply_to("alice+old@gmail.com", "acxiom", true),
            "alice+enk-acxiom@gmail.com"
        );
        assert_eq!(
            compute_reply_to("alice@gmail.com", "acxiom", false),
            "alice@gmail.com"
        );
    }

    #[tokio::test]
    async fn dry_run_generates_previews_without_mutating_vault() {
        let (dir, mut vault, profile_id, _) = setup_test_vault(20);
        let preview_dir = dir.path().join("previews");
        let engine = DispatchEngine::dry_run();
        let opts = DispatchOptions {
            dry_run: true,
            max_batch: 10,
            preview_out_dir: Some(preview_dir.clone()),
            min_delay_ms: 0,
            max_delay_ms: 0,
            ..Default::default()
        };

        let report = engine
            .dispatch_queued_for_profile(&mut vault, profile_id, None, &opts)
            .await
            .unwrap();

        assert!(report.dry_run);
        assert_eq!(report.preview_count(), 2);
        assert_eq!(report.skipped_web_only_count(), 1);
        assert_eq!(report.sent_count(), 0);

        // Vault must still have 3 queued requests and 0 sent messages.
        assert_eq!(
            vault
                .list_requests(Some(profile_id), Some(RequestStatus::Queued))
                .unwrap()
                .len(),
            3
        );
        assert_eq!(vault.list_sent_messages(None).unwrap().len(), 0);
        assert_eq!(fs::read_dir(&preview_dir).unwrap().count(), 2);
    }

    #[tokio::test]
    async fn live_dispatch_archives_eml_and_enforces_daily_send_limit() {
        let (_dir, mut vault, profile_id, mailbox_id) = setup_test_vault(1);
        let mock = Arc::new(RecordingMockTransport::default());
        let engine = DispatchEngine::new(mock.clone());
        let opts = DispatchOptions {
            dry_run: false,
            max_batch: 10,
            min_delay_ms: 0,
            max_delay_ms: 0,
            ..Default::default()
        };

        let report = engine
            .dispatch_queued_for_profile(&mut vault, profile_id, None, &opts)
            .await
            .unwrap();

        // Daily limit is 1: 1 email sent, 1 skipped due to daily cap, 1 skipped as web-form-only.
        assert_eq!(report.sent_count(), 1);
        assert_eq!(report.skipped_cap_count(), 1);
        assert_eq!(report.skipped_web_only_count(), 1);

        let sent_via_mock = mock.sent.lock().unwrap();
        assert_eq!(sent_via_mock.len(), 1);
        assert!(sent_via_mock[0].reply_to_address.contains("+enk-"));
        assert!(!sent_via_mock[0].raw_eml.contains("500 Private Lane"));

        // Verify encrypted SQLCipher archival & 24h counter.
        let archived = vault.list_sent_messages(None).unwrap();
        assert_eq!(archived.len(), 1);
        assert!(archived[0].raw_eml.contains("Message-ID: <enk-"));
        assert_eq!(
            vault
                .count_sent_last_24h_for_mailbox(mailbox_id, Utc::now())
                .unwrap(),
            1
        );
    }

    #[tokio::test]
    async fn overdue_followup_dispatches_with_followup_template_and_sla() {
        let (_dir, mut vault, profile_id, _mailbox_id) = setup_test_vault(5);
        let mock = Arc::new(RecordingMockTransport::default());
        let engine = DispatchEngine::new(mock.clone());

        // Move one email broker request to Sent (attempt 1) -> Overdue.
        let req = vault
            .list_requests(Some(profile_id), Some(RequestStatus::Queued))
            .unwrap()
            .into_iter()
            .find(|r| r.broker_id == "acxiom")
            .unwrap();
        vault
            .transition_request_by_ref(&req.reference_code, RequestStatus::Sent, None)
            .unwrap();
        vault
            .transition_request_by_ref(&req.reference_code, RequestStatus::Overdue, None)
            .unwrap();

        let before = Utc::now();
        let opts = DispatchOptions {
            dry_run: false,
            max_batch: 10,
            min_delay_ms: 0,
            max_delay_ms: 0,
            include_overdue_followups: true,
            follow_up_sla_days: Some(12),
            ..Default::default()
        };

        let report = engine
            .dispatch_queued_for_profile(&mut vault, profile_id, None, &opts)
            .await
            .unwrap();

        assert_eq!(report.sent_count(), 2); // 1 remaining queued email + 1 overdue follow-up
        let followup_sent = mock
            .sent
            .lock()
            .unwrap()
            .iter()
            .find(|m| m.reference_code == req.reference_code)
            .cloned()
            .expect("overdue follow-up must be sent");
        assert_eq!(followup_sent.template_key, "follow_up");

        let updated = vault
            .find_request_by_reference(&req.reference_code)
            .unwrap()
            .unwrap();
        assert_eq!(updated.status, RequestStatus::Sent);
        assert_eq!(updated.attempt_count, 2);
        let next = updated.next_action_at.unwrap();
        assert!(next >= before + chrono::Duration::days(11));
        assert!(next <= before + chrono::Duration::days(13));
    }

    #[tokio::test]
    async fn single_request_verification_dispatch_discloses_verification_fields_and_marks_in_progress()
    {
        let (_dir, mut vault, profile_id, _mailbox_id) = setup_test_vault(5);
        let mock = Arc::new(RecordingMockTransport::default());
        let engine = DispatchEngine::new(mock.clone());

        let req = vault
            .list_requests(Some(profile_id), Some(RequestStatus::Queued))
            .unwrap()
            .into_iter()
            .find(|r| r.broker_id == "acxiom")
            .unwrap();

        // Guard: Queued request cannot be sent via verification stage (no PII leak, no SMTP send).
        let rejected_queued = engine
            .dispatch_single_request(
                &mut vault,
                &req.reference_code,
                None,
                DisclosureStage::Verification,
                false,
            )
            .await;
        assert!(matches!(
            rejected_queued,
            Err(MailError::InvalidRequestState {
                current: RequestStatus::Queued,
                ..
            })
        ));
        assert_eq!(mock.sent.lock().unwrap().len(), 0);

        vault
            .transition_request_by_ref(&req.reference_code, RequestStatus::Sent, None)
            .unwrap();
        vault
            .transition_request_by_ref(
                &req.reference_code,
                RequestStatus::VerificationNeeded,
                None,
            )
            .unwrap();

        // Dry-run preview shows verification-only StreetAddress without mutating status.
        let preview = engine
            .dispatch_single_request(
                &mut vault,
                &req.reference_code,
                None,
                DisclosureStage::Verification,
                true,
            )
            .await
            .unwrap();
        match preview {
            DispatchItemOutcome::DryRunPreview {
                disclosed_fields,
                body_text,
                ..
            } => {
                assert!(disclosed_fields.iter().any(|f| f == "street_address"));
                assert!(body_text.contains("500 Private Lane"));
            }
            other => panic!("expected DryRunPreview, got {other:?}"),
        }
        assert_eq!(
            vault
                .find_request_by_reference(&req.reference_code)
                .unwrap()
                .unwrap()
                .status,
            RequestStatus::VerificationNeeded
        );

        // Live send transitions VerificationNeeded -> InProgress and archives receipt.
        let sent = engine
            .dispatch_single_request(
                &mut vault,
                &req.reference_code,
                None,
                DisclosureStage::Verification,
                false,
            )
            .await
            .unwrap();
        assert!(matches!(sent, DispatchItemOutcome::Sent { .. }));
        assert_eq!(mock.sent.lock().unwrap().len(), 1);
        let updated = vault
            .find_request_by_reference(&req.reference_code)
            .unwrap()
            .unwrap();
        assert_eq!(updated.status, RequestStatus::InProgress);
        assert_eq!(vault.list_sent_messages(Some(&req.reference_code)).unwrap().len(), 1);

        // Guard: Duplicate verification submit on InProgress must fail before touching SMTP.
        let rejected_dup = engine
            .dispatch_single_request(
                &mut vault,
                &req.reference_code,
                None,
                DisclosureStage::Verification,
                false,
            )
            .await;
        assert!(matches!(
            rejected_dup,
            Err(MailError::InvalidRequestState {
                current: RequestStatus::InProgress,
                ..
            })
        ));
        assert_eq!(mock.sent.lock().unwrap().len(), 1);
    }
}
