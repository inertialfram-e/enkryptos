use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fmt;
use thiserror::Error;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Supported privacy jurisdictions controlling legal template selection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Jurisdiction {
    UsNewYork,
    UsCalifornia,
    UsOtherState(String),
    EuGdpr,
    UkGdpr,
    Other(String),
}

impl Jurisdiction {
    /// Parse a human-entered US state code or jurisdiction token.
    pub fn from_code(input: &str) -> Self {
        match input.trim().to_ascii_uppercase().as_str() {
            "NY" | "US-NY" | "NEW YORK" => Self::UsNewYork,
            "CA" | "US-CA" | "CALIFORNIA" => Self::UsCalifornia,
            "EU" | "GDPR" => Self::EuGdpr,
            "UK" | "GB" | "UK-GDPR" => Self::UkGdpr,
            other if other.len() == 2 && other.chars().all(|c| c.is_ascii_alphabetic()) => {
                Self::UsOtherState(other.to_string())
            }
            other => Self::Other(other.to_string()),
        }
    }

    /// Template key selected for this jurisdiction and minor flag.
    pub fn default_template_key(&self, is_minor: bool) -> &'static str {
        match (self, is_minor) {
            (Self::UsNewYork, true) => "ny_child_cdpa",
            (Self::UsCalifornia, _) => "us_ccpa",
            (Self::EuGdpr, _) => "eu_gdpr",
            (Self::UkGdpr, _) => "uk_gdpr",
            _ => "us_universal",
        }
    }
}

impl fmt::Display for Jurisdiction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UsNewYork => write!(f, "US-NY"),
            Self::UsCalifornia => write!(f, "US-CA"),
            Self::UsOtherState(st) => write!(f, "US-{st}"),
            Self::EuGdpr => write!(f, "EU-GDPR"),
            Self::UkGdpr => write!(f, "UK-GDPR"),
            Self::Other(code) => write!(f, "{code}"),
        }
    }
}

/// Physical mailing address stored in the encrypted vault.
/// Zeroized on drop to minimize lingering PII in memory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Address {
    pub street: Option<String>,
    pub city: String,
    pub state: String,
    pub postal_code: String,
    pub country: String,
    #[zeroize(skip)]
    pub is_current: bool,
}

/// Family member identity profile stored encrypted in SQLCipher.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Profile {
    #[zeroize(skip)]
    pub id: Uuid,
    pub full_name: String,
    pub aliases: Vec<String>,
    pub emails: Vec<String>,
    pub phones: Vec<String>,
    pub addresses: Vec<Address>,
    #[zeroize(skip)]
    pub jurisdiction: Jurisdiction,
    /// Enables NY Child Data Protection Act (GBL Art. 39-FF) templates when in NY.
    #[zeroize(skip)]
    pub is_minor: bool,
    #[zeroize(skip)]
    pub default_mailbox_id: Option<Uuid>,
    #[zeroize(skip)]
    pub created_at: DateTime<Utc>,
    #[zeroize(skip)]
    pub updated_at: DateTime<Utc>,
}

/// Redacted Debug impl so Profile PII never leaks into tracing/debug logs.
impl fmt::Debug for Profile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Profile")
            .field("id", &self.id)
            .field("jurisdiction", &self.jurisdiction)
            .field("is_minor", &self.is_minor)
            .field("email_count", &self.emails.len())
            .field("address_count", &self.addresses.len())
            .field("default_mailbox_id", &self.default_mailbox_id)
            .finish()
    }
}

/// Authentication mechanism for Gmail / SMTP+IMAP mailboxes.
/// Supports App Password now while leaving a clean seam for XOAUTH2 later.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AuthMechanism {
    AppPassword {
        secret: String,
    },
    XOAuth2 {
        client_id: String,
        refresh_token: String,
    },
}

impl fmt::Debug for AuthMechanism {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AppPassword { .. } => write!(f, "AuthMechanism::AppPassword([REDACTED])"),
            Self::XOAuth2 { .. } => write!(f, "AuthMechanism::XOAuth2([REDACTED])"),
        }
    }
}

/// Mailbox configuration (Gmail by default, extensible to Fastmail/Proton/custom SMTP+IMAP).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct MailboxConfig {
    #[zeroize(skip)]
    pub id: Uuid,
    pub label: String,
    pub email_address: String,
    pub smtp_host: String,
    #[zeroize(skip)]
    pub smtp_port: u16,
    pub imap_host: String,
    #[zeroize(skip)]
    pub imap_port: u16,
    pub auth: AuthMechanism,
    /// Conservative outgoing cap per day to protect Gmail sender reputation.
    #[zeroize(skip)]
    pub daily_send_limit: u16,
    /// Whether to use plus-addressing (e.g., user+enk-broker@gmail.com) for Reply-To/From routing.
    #[zeroize(skip)]
    pub use_plus_addressing: bool,
    #[zeroize(skip)]
    pub created_at: DateTime<Utc>,
}

impl MailboxConfig {
    /// Construct a standard Gmail SMTP/IMAP configuration using a 2FA App Password.
    pub fn gmail_app_password(
        label: impl Into<String>,
        email_address: impl Into<String>,
        app_password: impl Into<String>,
        daily_send_limit: u16,
    ) -> Self {
        Self {
            id: Uuid::new_v4(),
            label: label.into(),
            email_address: email_address.into(),
            smtp_host: "smtp.gmail.com".to_string(),
            smtp_port: 587,
            imap_host: "imap.gmail.com".to_string(),
            imap_port: 993,
            auth: AuthMechanism::AppPassword {
                secret: app_password.into(),
            },
            daily_send_limit: daily_send_limit.clamp(1, 100),
            use_plus_addressing: true,
            created_at: Utc::now(),
        }
    }
}

impl fmt::Debug for MailboxConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MailboxConfig")
            .field("id", &self.id)
            .field("label", &self.label)
            .field("smtp_host", &self.smtp_host)
            .field("imap_host", &self.imap_host)
            .field("auth", &self.auth)
            .field("daily_send_limit", &self.daily_send_limit)
            .finish()
    }
}

/// Privacy minimization tier controlling disclosure order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "u8", into = "u8")]
pub enum Tier {
    Tier1PeopleSearch = 1,
    Tier2RegisteredMinimal = 2,
    Tier3DeepSweep = 3,
}

impl TryFrom<u8> for Tier {
    type Error = String;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Tier1PeopleSearch),
            2 => Ok(Self::Tier2RegisteredMinimal),
            3 => Ok(Self::Tier3DeepSweep),
            other => Err(format!("invalid broker tier {other}: expected 1, 2, or 3")),
        }
    }
}

impl From<Tier> for u8 {
    fn from(tier: Tier) -> Self {
        tier as u8
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrokerCategory {
    PeopleSearch,
    MarketingAggregator,
    B2bData,
    BackgroundCheck,
    FinancialCredit,
    LocationMobile,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum BrokerChannel {
    Email {
        address: String,
    },
    WebForm {
        url: String,
        #[serde(default)]
        notes: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PiiField {
    FullName,
    Email,
    State,
    City,
    PostalCode,
    StreetAddress,
    Phone,
    ListingUrl,
    BirthYear,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequiredFields {
    pub initial: Vec<PiiField>,
    #[serde(default)]
    pub verification: Vec<PiiField>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationMethod {
    None,
    EmailLink,
    Captcha,
    SmsOrCall,
    ProfileLookup,
    IdRedacted,
}

/// Declarative data-broker entry loaded from `brokers/**/*.yaml` or state CSV registries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Broker {
    pub id: String,
    pub name: String,
    pub domain: String,
    pub tier: Tier,
    pub category: BrokerCategory,
    pub channels: Vec<BrokerChannel>,
    pub required_fields: RequiredFields,
    #[serde(default)]
    pub verification_methods: Vec<VerificationMethod>,
    #[serde(default = "default_true")]
    pub honors_non_statutory_us: bool,
    pub expected_sla_days: u16,
    pub recheck_days: u16,
    #[serde(default)]
    pub sources: Vec<String>,
    #[serde(default)]
    pub notes: Option<String>,
}

fn default_true() -> bool {
    true
}

impl Broker {
    pub fn primary_email(&self) -> Option<&str> {
        self.channels.iter().find_map(|c| match c {
            BrokerChannel::Email { address } => Some(address.as_str()),
            _ => None,
        })
    }

    pub fn primary_web_form(&self) -> Option<&str> {
        self.channels.iter().find_map(|c| match c {
            BrokerChannel::WebForm { url, .. } => Some(url.as_str()),
            _ => None,
        })
    }
}

/// Request lifecycle states per (Profile, Broker).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestStatus {
    Queued,
    Sent,
    VerificationNeeded,
    InProgress,
    Removed,
    NoRecord,
    JurisdictionRestricted,
    Bounced,
    Overdue,
    NonCompliant,
    RecheckDue,
}

impl fmt::Display for RequestStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Queued => "queued",
            Self::Sent => "sent",
            Self::VerificationNeeded => "verification_needed",
            Self::InProgress => "in_progress",
            Self::Removed => "removed",
            Self::NoRecord => "no_record",
            Self::JurisdictionRestricted => "jurisdiction_restricted",
            Self::Bounced => "bounced",
            Self::Overdue => "overdue",
            Self::NonCompliant => "non_compliant",
            Self::RecheckDue => "recheck_due",
        };
        write!(f, "{s}")
    }
}

impl RequestStatus {
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "queued" => Some(Self::Queued),
            "sent" => Some(Self::Sent),
            "verification_needed" => Some(Self::VerificationNeeded),
            "in_progress" => Some(Self::InProgress),
            "removed" => Some(Self::Removed),
            "no_record" => Some(Self::NoRecord),
            "jurisdiction_restricted" => Some(Self::JurisdictionRestricted),
            "bounced" => Some(Self::Bounced),
            "overdue" => Some(Self::Overdue),
            "non_compliant" => Some(Self::NonCompliant),
            "recheck_due" => Some(Self::RecheckDue),
            _ => None,
        }
    }

    /// Valid state machine transitions preventing accidental corruption of request lifecycles.
    pub fn can_transition_to(self, next: Self) -> bool {
        if self == next {
            return true;
        }
        matches!(
            (self, next),
            (Self::Queued, Self::Sent)
                | (Self::Sent, Self::VerificationNeeded)
                | (Self::Sent, Self::InProgress)
                | (Self::Sent, Self::Removed)
                | (Self::Sent, Self::NoRecord)
                | (Self::Sent, Self::JurisdictionRestricted)
                | (Self::Sent, Self::Bounced)
                | (Self::Sent, Self::Overdue)
                | (Self::VerificationNeeded, Self::InProgress)
                | (Self::VerificationNeeded, Self::Removed)
                | (Self::VerificationNeeded, Self::Overdue)
                | (Self::InProgress, Self::VerificationNeeded)
                | (Self::InProgress, Self::Removed)
                | (Self::InProgress, Self::NoRecord)
                | (Self::InProgress, Self::JurisdictionRestricted)
                | (Self::InProgress, Self::Overdue)
                | (Self::Overdue, Self::Sent)
                | (Self::Overdue, Self::InProgress)
                | (Self::Overdue, Self::Removed)
                | (Self::Overdue, Self::NonCompliant)
                | (Self::Removed, Self::RecheckDue)
                | (Self::NoRecord, Self::RecheckDue)
                | (Self::RecheckDue, Self::Queued)
                | (Self::Bounced, Self::Queued)
                | (Self::JurisdictionRestricted, Self::Queued)
        )
    }
}

#[derive(Debug, Error)]
pub enum StateTransitionError {
    #[error("invalid state transition from `{from}` to `{to}`")]
    InvalidTransition {
        from: RequestStatus,
        to: RequestStatus,
    },
}

/// A tracked deletion/opt-out request for one family profile at one broker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemovalRequest {
    pub id: Uuid,
    pub profile_id: Uuid,
    pub broker_id: String,
    /// Deterministic short token embedded in outgoing email footers (e.g., `ENK-8F3A21`).
    pub reference_code: String,
    pub status: RequestStatus,
    pub attempt_count: u32,
    pub last_sent_at: Option<DateTime<Utc>>,
    pub next_action_at: Option<DateTime<Utc>>,
    pub notes: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl RemovalRequest {
    pub fn new_queued(profile_id: Uuid, broker_id: impl Into<String>) -> Self {
        let id = Uuid::new_v4();
        let short_hex = &id.simple().to_string()[..8].to_ascii_uppercase();
        let now = Utc::now();
        Self {
            id,
            profile_id,
            broker_id: broker_id.into(),
            reference_code: format!("ENK-{short_hex}"),
            status: RequestStatus::Queued,
            attempt_count: 0,
            last_sent_at: None,
            next_action_at: Some(now),
            notes: None,
            created_at: now,
            updated_at: now,
        }
    }

    pub fn transition(
        &mut self,
        next: RequestStatus,
        note: Option<String>,
    ) -> Result<(), StateTransitionError> {
        if !self.status.can_transition_to(next) {
            return Err(StateTransitionError::InvalidTransition {
                from: self.status,
                to: next,
            });
        }
        let now = Utc::now();
        if next == RequestStatus::Sent {
            self.attempt_count += 1;
            self.last_sent_at = Some(now);
        }
        self.status = next;
        if let Some(n) = note {
            self.notes = Some(n);
        }
        self.updated_at = now;
        Ok(())
    }
}

/// High-impact one-time US federal/industry opt-outs outside typical broker lists.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FederalOptOutItem {
    pub id: &'static str,
    pub name: &'static str,
    pub url: &'static str,
    pub scope: &'static str,
    pub frequency: &'static str,
}

pub fn federal_opt_out_checklist() -> Vec<FederalOptOutItem> {
    vec![
        FederalOptOutItem {
            id: "optoutprescreen",
            name: "OptOutPrescreen (Equifax, Experian, Innovis, TransUnion)",
            url: "https://www.optoutprescreen.com/",
            scope: "Stops credit bureaus from selling your info for prescreened credit & insurance offers",
            frequency: "Every 5 years online (or permanent by mail)",
        },
        FederalOptOutItem {
            id: "national_dnc",
            name: "FTC National Do Not Call Registry",
            url: "https://www.donotcall.gov/",
            scope: "Registers family phone numbers against compliant telemarketers",
            frequency: "Permanent (does not expire)",
        },
        FederalOptOutItem {
            id: "dmachoice",
            name: "ANA DMAchoice Direct Mail Opt-Out",
            url: "https://www.dmachoice.org/",
            scope: "Reduces direct marketing mail from ANA member lists (small verification fee may apply)",
            frequency: "Every 10 years",
        },
        FederalOptOutItem {
            id: "lexisnexis_full",
            name: "LexisNexis Consumer Opt-Out & Freeze",
            url: "https://optout.lexisnexis.com/",
            scope: "Suppresses public-record profile aggregation (one of the largest upstream US brokers)",
            frequency: "One-time (verify annually)",
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ny_minor_selects_cdpa_template() {
        assert_eq!(
            Jurisdiction::UsNewYork.default_template_key(true),
            "ny_child_cdpa"
        );
        assert_eq!(
            Jurisdiction::UsNewYork.default_template_key(false),
            "us_universal"
        );
    }

    #[test]
    fn state_machine_enforces_valid_transitions() {
        let mut req = RemovalRequest::new_queued(Uuid::new_v4(), "acxiom");
        assert!(req.reference_code.starts_with("ENK-"));
        assert!(req.transition(RequestStatus::Removed, None).is_err());
        req.transition(RequestStatus::Sent, Some("dispatched".into()))
            .unwrap();
        assert_eq!(req.attempt_count, 1);
        req.transition(RequestStatus::VerificationNeeded, None)
            .unwrap();
        req.transition(RequestStatus::InProgress, None).unwrap();
        req.transition(RequestStatus::Removed, Some("confirmed".into()))
            .unwrap();
        req.transition(RequestStatus::RecheckDue, None).unwrap();
        req.transition(RequestStatus::Queued, None).unwrap();
    }

    #[test]
    fn profile_debug_redacts_pii() {
        let profile = Profile {
            id: Uuid::new_v4(),
            full_name: "Secret Person".into(),
            aliases: vec![],
            emails: vec!["secret.person@gmail.com".into()],
            phones: vec!["212-555-0199".into()],
            addresses: vec![],
            jurisdiction: Jurisdiction::UsNewYork,
            is_minor: false,
            default_mailbox_id: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        let rendered = format!("{profile:?}");
        assert!(!rendered.contains("Secret Person"));
        assert!(!rendered.contains("secret.person@gmail.com"));
        assert!(!rendered.contains("212-555-0199"));
    }

    #[test]
    fn state_machine_matches_formal_invariants() {
        let all = [
            RequestStatus::Queued,
            RequestStatus::Sent,
            RequestStatus::VerificationNeeded,
            RequestStatus::InProgress,
            RequestStatus::Removed,
            RequestStatus::NoRecord,
            RequestStatus::JurisdictionRestricted,
            RequestStatus::Bounced,
            RequestStatus::Overdue,
            RequestStatus::NonCompliant,
            RequestStatus::RecheckDue,
        ];

        let mut non_self_edges = 0usize;
        for &from in &all {
            assert!(
                from.can_transition_to(from),
                "reflexivity violated for {from}"
            );
            for &to in &all {
                if from != to && from.can_transition_to(to) {
                    non_self_edges += 1;
                }
                if from == RequestStatus::Queued && from != to {
                    assert_eq!(
                        from.can_transition_to(to),
                        to == RequestStatus::Sent,
                        "queued must only exit to sent, got {to}"
                    );
                }
                if from == RequestStatus::NonCompliant && from != to {
                    assert!(
                        !from.can_transition_to(to),
                        "non_compliant must be absorbing, allowed {to}"
                    );
                }
            }
        }
        assert_eq!(non_self_edges, 25);
    }
}

