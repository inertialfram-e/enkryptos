use chrono::{DateTime, Utc};
use enkryptos_core::{Broker, PiiField, Profile, RemovalRequest};
use minijinja::{Environment, context};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use thiserror::Error;

/// Controls which subset of a profile's PII is included in an outgoing email.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisclosureStage {
    /// Minimal PII declared in `broker.required_fields.initial` (default for first contact).
    Initial,
    /// Includes both `initial` and `verification` fields only after a broker asks to verify identity.
    Verification,
}

impl DisclosureStage {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Initial => "initial",
            Self::Verification => "verification",
        }
    }
}

/// Fully rendered email ready for SMTP dispatch or dry-run inspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderedEmail {
    pub template_key: String,
    pub disclosure_stage: DisclosureStage,
    pub subject: String,
    pub body_text: String,
    pub disclosed_fields: Vec<String>,
}

#[derive(Debug, Error)]
pub enum TemplateError {
    #[error("template rendering failed: {0}")]
    Render(#[from] minijinja::Error),
    #[error("unknown template key `{0}`")]
    UnknownTemplate(String),
}

const US_UNIVERSAL_BODY: &str = r#"Hello {{ broker_name }} Privacy Team,

I am writing to request the deletion and suppression of any personal information your organization holds, collects, sells, or shares about me, and to opt out of any future sale, sharing, or targeted profiling of my personal data.

Please treat this as a universal U.S. consumer deletion and opt-out request under your privacy policy and any applicable federal or state privacy protections.

Minimal identifying information to locate my record:
{% for item in identifiers %}- {{ item.label }}: {{ item.value }}
{% endfor %}
Please do not use the information provided in this email for any purpose other than locating, deleting, and suppressing my record. If you do not hold any record matching these details, please confirm that in writing and discard this message.

Please confirm completion (or let me know if any additional verification is strictly required) by replying to this email within {{ sla_days }} days.

Thank you,
{{ sender_name }}

---
Reference: {{ reference_code }}
Date: {{ date_utc }}
"#;

const NY_CHILD_CDPA_BODY: &str = r#"Hello {{ broker_name }} Privacy Team,

I am writing as the parent/guardian on behalf of a minor resident of the State of New York (under 18 years of age) pursuant to the New York Child Data Protection Act (New York General Business Law Article 39-FF) and any other applicable federal or state privacy laws.

Under NY GBL Article 39-FF, the sale of a minor's personal data is prohibited and operators must delete a minor's personal data within 30 days. Please immediately:
1. Delete all personal data held, collected, or inferred about the minor listed below;
2. Cease any sale, sharing, or processing of their personal data; and
3. Add their identifiers to your suppression list strictly to prevent re-collection.

Minimal identifying information to locate the record:
{% for item in identifiers %}- {{ item.label }}: {{ item.value }}
{% endfor %}
Please confirm completion in writing by replying to this email within 30 days.

Sincerely,
Parent/Guardian of {{ sender_name }}

---
Reference: {{ reference_code }}
Date: {{ date_utc }}
"#;

const US_CCPA_BODY: &str = r#"Hello {{ broker_name }} Privacy Team,

As a California resident exercising my rights under the California Consumer Privacy Act as amended by the California Privacy Rights Act (Cal. Civ. Code § 1798.105 and § 1798.120), I request that you:
1. Permanently delete all personal information (including inferences) you have collected or maintain about me, and direct your service providers and contractors to do the same;
2. Opt me out of the sale or sharing of my personal information; and
3. Retain only the minimum suppression record required to prevent re-collection.

Minimal identifying information to locate my record:
{% for item in identifiers %}- {{ item.label }}: {{ item.value }}
{% endfor %}
Please do not use these details for any purpose other than verifying and fulfilling this request. Please respond within the statutory 45-day period.

Thank you,
{{ sender_name }}

---
Reference: {{ reference_code }}
Date: {{ date_utc }}
"#;

const EU_GDPR_BODY: &str = r#"Hello {{ broker_name }} Data Protection Officer / Privacy Team,

Pursuant to Article 17 (Right to Erasure) and Article 21 (Right to Object) of the General Data Protection Regulation (GDPR), I formally request the erasure of all personal data you hold concerning me and the immediate cessation of any further processing, profiling, or transfer of my data.

Minimal identifying information to locate my record:
{% for item in identifiers %}- {{ item.label }}: {{ item.value }}
{% endfor %}
Please confirm completion without undue delay and in any event within one month of receipt as required by Article 12(3) GDPR.

Sincerely,
{{ sender_name }}

---
Reference: {{ reference_code }}
Date: {{ date_utc }}
"#;

const UK_GDPR_BODY: &str = r#"Hello {{ broker_name }} Data Protection Officer / Privacy Team,

Pursuant to Article 17 (Right to Erasure) and Article 21 (Right to Object) of the UK GDPR and the Data Protection Act 2018, I formally request the erasure of all personal data you hold concerning me and the cessation of any further processing, profiling, or sharing of my data.

Minimal identifying information to locate my record:
{% for item in identifiers %}- {{ item.label }}: {{ item.value }}
{% endfor %}
Please confirm completion without undue delay and within one month of receipt.

Sincerely,
{{ sender_name }}

---
Reference: {{ reference_code }}
Date: {{ date_utc }}
"#;

const FOLLOW_UP_BODY: &str = r#"Hello {{ broker_name }} Privacy Team,

This is a polite follow-up (attempt #{{ attempt_number }}) regarding my personal data deletion and opt-out request originally sent on {{ original_sent_date }}.

I have not yet received written confirmation that my personal information has been deleted or suppressed. For your convenience, here are the minimal identifying details from my original request:
{% for item in identifiers %}- {{ item.label }}: {{ item.value }}
{% endfor %}
Please reply to this email with a status update or confirmation of removal.

Thank you,
{{ sender_name }}

---
Reference: {{ reference_code }}
Date: {{ date_utc }}
"#;

#[derive(Debug, Clone, Serialize)]
struct IdentifierRow {
    label: &'static str,
    value: String,
    field_key: &'static str,
}

/// Renders jurisdiction-appropriate, PII-minimized deletion requests via MiniJinja.
pub struct TemplateEngine {
    env: Environment<'static>,
}

impl Default for TemplateEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl TemplateEngine {
    pub fn new() -> Self {
        let mut env = Environment::new();
        env.add_template("us_universal", US_UNIVERSAL_BODY)
            .expect("valid us_universal template");
        env.add_template("ny_child_cdpa", NY_CHILD_CDPA_BODY)
            .expect("valid ny_child_cdpa template");
        env.add_template("us_ccpa", US_CCPA_BODY)
            .expect("valid us_ccpa template");
        env.add_template("eu_gdpr", EU_GDPR_BODY)
            .expect("valid eu_gdpr template");
        env.add_template("uk_gdpr", UK_GDPR_BODY)
            .expect("valid uk_gdpr template");
        env.add_template("follow_up", FOLLOW_UP_BODY)
            .expect("valid follow_up template");
        Self { env }
    }

    /// Render the initial (or verification-stage) deletion request for `(profile, broker, request)`.
    pub fn render_request(
        &self,
        profile: &Profile,
        broker: &Broker,
        request: &RemovalRequest,
        stage: DisclosureStage,
        now: DateTime<Utc>,
    ) -> Result<RenderedEmail, TemplateError> {
        let is_follow_up = request.attempt_count > 0 && stage == DisclosureStage::Initial;
        let template_key = if is_follow_up {
            "follow_up".to_string()
        } else {
            profile
                .jurisdiction
                .default_template_key(profile.is_minor)
                .to_string()
        };

        let identifiers = build_minimized_identifiers(profile, broker, stage);
        let disclosed_fields = identifiers
            .iter()
            .map(|row| row.field_key.to_string())
            .collect();

        let tmpl = self
            .env
            .get_template(&template_key)
            .map_err(|_| TemplateError::UnknownTemplate(template_key.clone()))?;

        let original_sent_date = request
            .last_sent_at
            .unwrap_or(request.created_at)
            .format("%Y-%m-%d")
            .to_string();

        let body_text = tmpl.render(context! {
            broker_name => broker.name,
            sender_name => profile.full_name,
            identifiers => identifiers,
            sla_days => broker.expected_sla_days,
            reference_code => request.reference_code,
            date_utc => now.format("%Y-%m-%d").to_string(),
            attempt_number => request.attempt_count + 1,
            original_sent_date => original_sent_date,
        })?;

        let subject = if is_follow_up {
            format!(
                "Follow-Up: Personal Data Deletion & Opt-Out Request (Ref: {})",
                request.reference_code
            )
        } else if template_key == "ny_child_cdpa" {
            format!(
                "NY Child Data Protection Act Deletion Request (Ref: {})",
                request.reference_code
            )
        } else {
            format!(
                "Personal Data Deletion & Opt-Out Request (Ref: {})",
                request.reference_code
            )
        };

        Ok(RenderedEmail {
            template_key,
            disclosure_stage: stage,
            subject,
            body_text,
            disclosed_fields,
        })
    }
}

/// Extract ONLY the PII fields permitted by `broker.required_fields` for `stage`.
/// Prevents leaking home street addresses or phone numbers on initial sweeps.
fn build_minimized_identifiers(
    profile: &Profile,
    broker: &Broker,
    stage: DisclosureStage,
) -> Vec<IdentifierRow> {
    let mut allowed: HashSet<&PiiField> = broker.required_fields.initial.iter().collect();
    if stage == DisclosureStage::Verification {
        allowed.extend(broker.required_fields.verification.iter());
    }

    let current_addr = profile
        .addresses
        .iter()
        .find(|a| a.is_current)
        .or_else(|| profile.addresses.first());

    let mut rows = Vec::new();

    if allowed.contains(&PiiField::FullName) && !profile.full_name.trim().is_empty() {
        rows.push(IdentifierRow {
            label: "Full Name",
            value: profile.full_name.clone(),
            field_key: "full_name",
        });
    }
    if allowed.contains(&PiiField::Email) {
        if let Some(email) = profile.emails.first() {
            rows.push(IdentifierRow {
                label: "Email Address",
                value: email.clone(),
                field_key: "email",
            });
        }
    }
    if allowed.contains(&PiiField::StreetAddress) {
        if let Some(street) = current_addr.and_then(|a| a.street.as_ref()) {
            if !street.trim().is_empty() {
                rows.push(IdentifierRow {
                    label: "Street Address",
                    value: street.clone(),
                    field_key: "street_address",
                });
            }
        }
    }
    if allowed.contains(&PiiField::City) {
        if let Some(addr) = current_addr {
            if !addr.city.trim().is_empty() {
                rows.push(IdentifierRow {
                    label: "City",
                    value: addr.city.clone(),
                    field_key: "city",
                });
            }
        }
    }
    if allowed.contains(&PiiField::State) {
        if let Some(addr) = current_addr {
            if !addr.state.trim().is_empty() {
                rows.push(IdentifierRow {
                    label: "State",
                    value: addr.state.clone(),
                    field_key: "state",
                });
            }
        }
    }
    if allowed.contains(&PiiField::PostalCode) {
        if let Some(addr) = current_addr {
            if !addr.postal_code.trim().is_empty() {
                rows.push(IdentifierRow {
                    label: "Postal Code",
                    value: addr.postal_code.clone(),
                    field_key: "postal_code",
                });
            }
        }
    }
    if allowed.contains(&PiiField::Phone) {
        if let Some(phone) = profile.phones.first() {
            rows.push(IdentifierRow {
                label: "Phone Number",
                value: phone.clone(),
                field_key: "phone",
            });
        }
    }

    // Fallback safety: always include at least Full Name so a request is never empty.
    if rows.is_empty() && !profile.full_name.trim().is_empty() {
        rows.push(IdentifierRow {
            label: "Full Name",
            value: profile.full_name.clone(),
            field_key: "full_name",
        });
    }

    rows
}

#[cfg(test)]
mod tests {
    use super::*;
    use enkryptos_core::{
        Address, BrokerCategory, BrokerChannel, Jurisdiction, RequiredFields, Tier,
    };
    use uuid::Uuid;

    fn sample_profile(is_minor: bool) -> Profile {
        Profile {
            id: Uuid::new_v4(),
            full_name: "Alex Rivera".into(),
            aliases: vec!["A. Rivera".into()],
            emails: vec!["alex.privacy@gmail.com".into()],
            phones: vec!["212-555-0144".into()],
            addresses: vec![Address {
                street: Some("742 Secret Street Apt 4B".into()),
                city: "Brooklyn".into(),
                state: "NY".into(),
                postal_code: "11201".into(),
                country: "US".into(),
                is_current: true,
            }],
            jurisdiction: Jurisdiction::UsNewYork,
            is_minor,
            default_mailbox_id: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    fn sample_broker() -> Broker {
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
                verification: vec![PiiField::StreetAddress, PiiField::PostalCode],
            },
            verification_methods: vec![],
            honors_non_statutory_us: true,
            expected_sla_days: 45,
            recheck_days: 180,
            sources: vec!["starter".into()],
            notes: None,
        }
    }

    #[test]
    fn ny_adult_initial_email_minimizes_pii_and_never_claims_california() {
        let engine = TemplateEngine::new();
        let profile = sample_profile(false);
        let broker = sample_broker();
        let req = RemovalRequest::new_queued(profile.id, &broker.id);

        let rendered = engine
            .render_request(&profile, &broker, &req, DisclosureStage::Initial, Utc::now())
            .unwrap();

        assert_eq!(rendered.template_key, "us_universal");
        assert!(rendered.subject.contains(&req.reference_code));
        assert!(rendered.body_text.contains("Alex Rivera"));
        assert!(rendered.body_text.contains("alex.privacy@gmail.com"));
        assert!(rendered.body_text.contains("NY"));
        // Strict PII minimization: street address & phone must NOT appear on initial sweep!
        assert!(!rendered.body_text.contains("742 Secret Street"));
        assert!(!rendered.body_text.contains("212-555-0144"));
        // Honest NY framing: never misrepresents California residency.
        assert!(!rendered.body_text.contains("California resident"));
    }

    #[test]
    fn verification_stage_unlocks_additional_fields_when_requested() {
        let engine = TemplateEngine::new();
        let profile = sample_profile(false);
        let broker = sample_broker();
        let req = RemovalRequest::new_queued(profile.id, &broker.id);

        let rendered = engine
            .render_request(
                &profile,
                &broker,
                &req,
                DisclosureStage::Verification,
                Utc::now(),
            )
            .unwrap();

        assert!(rendered.body_text.contains("742 Secret Street Apt 4B"));
        assert!(rendered.body_text.contains("11201"));
        assert!(!rendered.body_text.contains("212-555-0144"));
    }

    #[test]
    fn ny_minor_uses_cdpa_statute_template() {
        let engine = TemplateEngine::new();
        let profile = sample_profile(true);
        let broker = sample_broker();
        let req = RemovalRequest::new_queued(profile.id, &broker.id);

        let rendered = engine
            .render_request(&profile, &broker, &req, DisclosureStage::Initial, Utc::now())
            .unwrap();

        assert_eq!(rendered.template_key, "ny_child_cdpa");
        assert!(rendered.body_text.contains("Article 39-FF"));
        assert!(rendered.subject.contains("NY Child Data Protection Act"));
    }

    #[test]
    fn subsequent_attempt_renders_follow_up_template() {
        let engine = TemplateEngine::new();
        let profile = sample_profile(false);
        let broker = sample_broker();
        let mut req = RemovalRequest::new_queued(profile.id, &broker.id);
        req.attempt_count = 1;

        let rendered = engine
            .render_request(&profile, &broker, &req, DisclosureStage::Initial, Utc::now())
            .unwrap();

        assert_eq!(rendered.template_key, "follow_up");
        assert!(rendered.subject.starts_with("Follow-Up:"));
        assert!(rendered.body_text.contains("attempt #2"));
    }
}
