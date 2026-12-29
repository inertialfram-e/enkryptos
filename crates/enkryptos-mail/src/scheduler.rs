use crate::{
    DispatchEngine, DispatchOptions, DispatchReport, ImapSource, MailError, MailTransport,
    PollOptions, PollReport, ReplySyncEngine,
};
use chrono::{DateTime, Utc};
use enkryptos_core::ReplyClassifier;
use enkryptos_templates::DisclosureStage;
use enkryptos_vault::{MaintenancePolicy, MaintenanceReport, Vault};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// Configuration for one periodic scheduler tick (maintenance + IMAP polling + optional auto-dispatch).
#[derive(Debug, Clone)]
pub struct SchedulerConfig {
    pub poll_interval_secs: u64,
    /// Disabled by default so daemons never send live Gmail messages without explicit opt-in.
    pub auto_dispatch_live: bool,
    pub dispatch_max_batch_per_profile: usize,
    pub maintenance_policy: MaintenancePolicy,
    pub poll_options: PollOptions,
    pub min_delay_ms: u64,
    pub max_delay_ms: u64,
}

impl Default for SchedulerConfig {
    fn default() -> Self {
        Self {
            poll_interval_secs: 900,
            auto_dispatch_live: false,
            dispatch_max_batch_per_profile: 5,
            maintenance_policy: MaintenancePolicy::default(),
            poll_options: PollOptions::default(),
            min_delay_ms: 3_000,
            max_delay_ms: 8_000,
        }
    }
}

/// Summary of one full maintenance + IMAP poll + optional dispatch cycle.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SchedulerTickReport {
    pub ran_at: DateTime<Utc>,
    pub maintenance: MaintenanceReport,
    pub poll_reports: Vec<PollReport>,
    pub poll_errors: Vec<String>,
    pub dispatch_reports: Vec<DispatchReport>,
    pub dispatch_errors: Vec<String>,
}

/// Execute one non-destructive lifecycle maintenance pass, poll all mailboxes, and
/// optionally dispatch queued + overdue follow-up emails if `config.auto_dispatch_live` is enabled.
pub async fn run_scheduler_tick(
    vault: &mut Vault,
    imap_source: Arc<dyn ImapSource>,
    transport: Arc<dyn MailTransport>,
    llm_fallback: Option<Arc<dyn ReplyClassifier>>,
    config: &SchedulerConfig,
    now: DateTime<Utc>,
) -> Result<SchedulerTickReport, MailError> {
    let maintenance = vault.run_lifecycle_maintenance(now, &config.maintenance_policy)?;

    let mut report = SchedulerTickReport {
        ran_at: now,
        maintenance,
        poll_reports: Vec::new(),
        poll_errors: Vec::new(),
        dispatch_reports: Vec::new(),
        dispatch_errors: Vec::new(),
    };

    let mailboxes = vault.list_mailboxes()?;
    let sync_engine = ReplySyncEngine::new(imap_source, llm_fallback);
    for mailbox in mailboxes {
        match sync_engine
            .poll_mailbox(vault, mailbox.id, &config.poll_options)
            .await
        {
            Ok(pr) => report.poll_reports.push(pr),
            Err(err) => {
                tracing::warn!(mailbox_id = %mailbox.id, error = %err, "scheduled IMAP poll failed");
                report.poll_errors.push(format!("mailbox {}: {err}", mailbox.id));
            }
        }
    }

    if config.auto_dispatch_live {
        let profiles = vault.list_profiles()?;
        let dispatcher = DispatchEngine::new(transport);
        let dispatch_opts = DispatchOptions {
            dry_run: false,
            max_batch: config.dispatch_max_batch_per_profile,
            disclosure_stage: DisclosureStage::Initial,
            min_delay_ms: config.min_delay_ms,
            max_delay_ms: config.max_delay_ms,
            preview_out_dir: None,
            include_overdue_followups: true,
            follow_up_sla_days: config.maintenance_policy.follow_up_interval_days,
        };
        for profile in profiles {
            match dispatcher
                .dispatch_queued_for_profile(vault, profile.id, None, &dispatch_opts)
                .await
            {
                Ok(dr) => report.dispatch_reports.push(dr),
                Err(MailError::NoMailboxAssigned(_)) => {
                    tracing::debug!(profile_id = %profile.id, "skipping scheduled dispatch (no mailbox assigned)");
                }
                Err(err) => {
                    tracing::warn!(profile_id = %profile.id, error = %err, "scheduled dispatch failed");
                    report
                        .dispatch_errors
                        .push(format!("profile {}: {err}", profile.id));
                }
            }
        }
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ImapFetchBatch, PreparedEmail, RawImapMessage};
    use async_trait::async_trait;
    use enkryptos_core::{
        Address, Broker, BrokerCategory, BrokerChannel, Jurisdiction, MailboxConfig, PiiField,
        Profile, RequestStatus, RequiredFields, Tier,
    };
    use std::sync::Mutex;
    use tempfile::tempdir;
    use uuid::Uuid;

    #[derive(Default)]
    struct MockImapQueue {
        next_batch: Mutex<Option<ImapFetchBatch>>,
    }

    #[async_trait]
    impl ImapSource for MockImapQueue {
        async fn fetch_new_messages(
            &self,
            _mailbox: &MailboxConfig,
            _folder: &str,
            _previous_cursor: Option<&enkryptos_vault::ImapCursor>,
            _limit: usize,
        ) -> Result<ImapFetchBatch, MailError> {
            let taken = self.next_batch.lock().unwrap().take();
            Ok(taken.unwrap_or(ImapFetchBatch {
                uidvalidity: 1,
                messages: vec![],
            }))
        }
    }

    #[derive(Default)]
    struct MockSmtpRecorder {
        sent: Mutex<Vec<PreparedEmail>>,
    }

    #[async_trait]
    impl MailTransport for MockSmtpRecorder {
        async fn send(
            &self,
            _mailbox: &MailboxConfig,
            email: &PreparedEmail,
        ) -> Result<(), MailError> {
            self.sent.lock().unwrap().push(email.clone());
            Ok(())
        }
    }

    #[tokio::test]
    async fn full_multi_month_scheduler_lifecycle() {
        let dir = tempdir().unwrap();
        let mut vault = Vault::init(&dir.path().join("vault.db"), "test-pass").unwrap();

        let mailbox =
            MailboxConfig::gmail_app_password("Family Gmail", "family@gmail.com", "abcd-efgh", 20);
        vault.upsert_mailbox(&mailbox).unwrap();

        let profile = Profile {
            id: Uuid::new_v4(),
            full_name: "Jordan NY".into(),
            aliases: vec![],
            emails: vec!["jordan@gmail.com".into()],
            phones: vec![],
            addresses: vec![Address {
                street: Some("100 Secret St".into()),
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

        let broker = Broker {
            id: "acxiom".into(),
            name: "Acxiom".into(),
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
            expected_sla_days: 30,
            recheck_days: 180,
            sources: vec!["test".into()],
            notes: None,
        };
        vault.upsert_brokers(&[broker]).unwrap();
        vault
            .queue_requests_for_tier(profile.id, Tier::Tier2RegisteredMinimal)
            .unwrap();

        let imap = Arc::new(MockImapQueue::default());
        let smtp = Arc::new(MockSmtpRecorder::default());
        let cfg = SchedulerConfig {
            auto_dispatch_live: true,
            min_delay_ms: 0,
            max_delay_ms: 0,
            ..Default::default()
        };

        // Tick 1: initial dispatch of queued request.
        let t0 = Utc::now();
        let r1 = run_scheduler_tick(&mut vault, imap.clone(), smtp.clone(), None, &cfg, t0)
            .await
            .unwrap();
        assert_eq!(r1.dispatch_reports[0].sent_count(), 1);
        let req = vault.list_requests(Some(profile.id), None).unwrap().remove(0);
        assert_eq!(req.status, RequestStatus::Sent);
        assert_eq!(req.attempt_count, 1);

        // Tick 2 (+35 days): SLA elapsed -> overdue -> auto follow-up sent (attempt 2).
        let t35 = t0 + chrono::Duration::days(35);
        let r2 = run_scheduler_tick(&mut vault, imap.clone(), smtp.clone(), None, &cfg, t35)
            .await
            .unwrap();
        assert_eq!(r2.maintenance.marked_overdue, vec![req.reference_code.clone()]);
        assert_eq!(r2.dispatch_reports[0].sent_count(), 1);
        {
            let sent = smtp.sent.lock().unwrap();
            assert_eq!(sent.len(), 2);
            assert_eq!(sent[1].template_key, "follow_up");
        }
        let req = vault
            .find_request_by_reference(&req.reference_code)
            .unwrap()
            .unwrap();
        assert_eq!(req.status, RequestStatus::Sent);
        assert_eq!(req.attempt_count, 2);

        // Tick 3 (+40 days): broker replies confirming removal via IMAP.
        let raw_eml = format!(
            "From: privacy@acxiom.com\r\nTo: family+enk-acxiom@gmail.com\r\nSubject: Re: Deletion Request (Ref: {})\r\nMessage-ID: <reply-1@acxiom.com>\r\n\r\nYour personal data has been deleted and suppressed.",
            req.reference_code
        );
        *imap.next_batch.lock().unwrap() = Some(ImapFetchBatch {
            uidvalidity: 1,
            messages: vec![RawImapMessage {
                uid: 101,
                raw_rfc822: raw_eml.into_bytes(),
            }],
        });
        let t40 = t0 + chrono::Duration::days(40);
        let r3 = run_scheduler_tick(&mut vault, imap.clone(), smtp.clone(), None, &cfg, t40)
            .await
            .unwrap();
        assert_eq!(r3.poll_reports[0].transitioned_count(), 1);
        let req = vault
            .find_request_by_reference(&req.reference_code)
            .unwrap()
            .unwrap();
        assert_eq!(req.status, RequestStatus::Removed);

        // Tick 4 (+230 days, >180d recheck window): recheck_due -> queued -> fresh dispatch (attempt 3).
        let t230 = t0 + chrono::Duration::days(230);
        let r4 = run_scheduler_tick(&mut vault, imap, smtp.clone(), None, &cfg, t230)
            .await
            .unwrap();
        assert_eq!(
            r4.maintenance.marked_recheck_due,
            vec![req.reference_code.clone()]
        );
        assert_eq!(
            r4.maintenance.requeued_from_recheck,
            vec![req.reference_code.clone()]
        );
        assert_eq!(r4.dispatch_reports[0].sent_count(), 1);
        let req_final = vault
            .find_request_by_reference(&req.reference_code)
            .unwrap()
            .unwrap();
        assert_eq!(req_final.status, RequestStatus::Sent);
        assert_eq!(req_final.attempt_count, 3);
        assert_eq!(smtp.sent.lock().unwrap().len(), 3);
    }
}
