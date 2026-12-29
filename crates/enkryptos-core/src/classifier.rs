use crate::models::{Profile, RequestStatus};
use async_trait::async_trait;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, OnceLock};
use thiserror::Error;

/// Raw inbound broker email handed to a [`ReplyClassifier`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncomingReply {
    pub from: String,
    pub subject: String,
    pub body_text: String,
    pub headers_summary: Option<String>,
}

/// Semantic outcome of classifying a broker's email reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplyClassification {
    Removed,
    NoRecord,
    VerificationNeeded,
    InProgress,
    JurisdictionRestricted,
    Bounced,
    NeedsHumanReview,
}

impl ReplyClassification {
    pub fn suggested_status(self) -> Option<RequestStatus> {
        match self {
            Self::Removed => Some(RequestStatus::Removed),
            Self::NoRecord => Some(RequestStatus::NoRecord),
            Self::VerificationNeeded => Some(RequestStatus::VerificationNeeded),
            Self::InProgress => Some(RequestStatus::InProgress),
            Self::JurisdictionRestricted => Some(RequestStatus::JurisdictionRestricted),
            Self::Bounced => Some(RequestStatus::Bounced),
            Self::NeedsHumanReview => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClassificationResult {
    pub classification: ReplyClassification,
    /// Confidence in [0.0, 1.0]. CompositeClassifier falls back to an optional LLM below threshold.
    pub confidence: f32,
    pub extracted_links: Vec<String>,
    pub reference_code: Option<String>,
    pub summary: String,
    pub classifier_name: String,
}

#[derive(Debug, Error)]
pub enum ClassifierError {
    #[error("classifier backend error: {0}")]
    Backend(String),
}

/// Pluggable async classifier interface.
///
/// Implementations:
/// - [`RuleBasedClassifier`] (default, deterministic, 100% offline)
/// - Future `enkryptos-llm::OpenAiCompatibleClassifier` (e.g., local Ollama / llama.cpp on Proxmox)
/// - [`CompositeClassifier`] combining rules first with optional LLM fallback on low confidence
#[async_trait]
pub trait ReplyClassifier: Send + Sync {
    fn name(&self) -> &'static str;

    async fn classify(&self, reply: &IncomingReply) -> Result<ClassificationResult, ClassifierError>;
}

/// Scrubs PII from email text before passing ambiguous replies to an optional LLM backend.
#[derive(Debug, Default, Clone)]
pub struct PiiRedactor {
    custom_terms: Vec<String>,
}

impl PiiRedactor {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_profile(profile: &Profile) -> Self {
        let mut terms = Vec::new();
        if !profile.full_name.trim().is_empty() {
            terms.push(profile.full_name.clone());
        }
        terms.extend(profile.aliases.iter().cloned());
        terms.extend(profile.emails.iter().cloned());
        terms.extend(profile.phones.iter().cloned());
        for addr in &profile.addresses {
            if let Some(street) = &addr.street {
                if !street.trim().is_empty() {
                    terms.push(street.clone());
                }
            }
        }
        // Longer terms first so full names/addresses are redacted before substrings.
        terms.sort_by_key(|t| std::cmp::Reverse(t.len()));
        Self {
            custom_terms: terms,
        }
    }

    pub fn scrub(&self, text: &str) -> String {
        static EMAIL_RE: OnceLock<Regex> = OnceLock::new();
        static PHONE_RE: OnceLock<Regex> = OnceLock::new();
        static SSN_RE: OnceLock<Regex> = OnceLock::new();

        let email_re = EMAIL_RE.get_or_init(|| {
            Regex::new(r"(?i)\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b").expect("valid email regex")
        });
        let phone_re = PHONE_RE.get_or_init(|| {
            Regex::new(r"\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b")
                .expect("valid phone regex")
        });
        let ssn_re =
            SSN_RE.get_or_init(|| Regex::new(r"\b\d{3}-\d{2}-\d{4}\b").expect("valid ssn regex"));

        let mut out = text.to_string();
        for term in &self.custom_terms {
            if term.len() >= 3 {
                let escaped = regex::escape(term);
                if let Ok(re) = Regex::new(&format!("(?i){escaped}")) {
                    out = re.replace_all(&out, "[REDACTED_PII]").into_owned();
                }
            }
        }
        out = ssn_re.replace_all(&out, "[REDACTED_SSN]").into_owned();
        out = email_re.replace_all(&out, "[REDACTED_EMAIL]").into_owned();
        out = phone_re.replace_all(&out, "[REDACTED_PHONE]").into_owned();
        out
    }
}

/// Deterministic, zero-dependency, offline classifier for broker replies.
#[derive(Debug, Default, Clone)]
pub struct RuleBasedClassifier;

impl RuleBasedClassifier {
    fn extract_reference_code(text: &str) -> Option<String> {
        static REF_RE: OnceLock<Regex> = OnceLock::new();
        let re = REF_RE.get_or_init(|| {
            Regex::new(r"\bENK-[A-Z0-9]{6,12}\b").expect("valid reference regex")
        });
        re.find(text).map(|m| m.as_str().to_string())
    }

    fn extract_verification_links(text: &str) -> Vec<String> {
        static URL_RE: OnceLock<Regex> = OnceLock::new();
        let re = URL_RE
            .get_or_init(|| Regex::new(r#"https?://[^\s<>"')\]}]+"#).expect("valid url regex"));
        let mut links: Vec<String> = re
            .find_iter(text)
            .map(|m| {
                m.as_str()
                    .trim_end_matches(['.', ',', ';', '!', '?'])
                    .to_string()
            })
            .filter(|url| {
                let lower = url.to_ascii_lowercase();
                lower.contains("verify")
                    || lower.contains("confirm")
                    || lower.contains("optout")
                    || lower.contains("opt-out")
                    || lower.contains("privacy")
                    || lower.contains("dsar")
                    || lower.contains("delete")
                    || lower.contains("onetrust")
                    || lower.contains("trustarc")
            })
            .collect();
        links.sort();
        links.dedup();
        links
    }
}

#[async_trait]
impl ReplyClassifier for RuleBasedClassifier {
    fn name(&self) -> &'static str {
        "rule_based_v1"
    }

    async fn classify(&self, reply: &IncomingReply) -> Result<ClassificationResult, ClassifierError> {
        let combined = format!("{}\n{}\n{}", reply.from, reply.subject, reply.body_text);
        let lower = combined.to_ascii_lowercase();
        let reference_code = Self::extract_reference_code(&combined);
        let extracted_links = Self::extract_verification_links(&reply.body_text);

        // 1. Hard bounces / delivery failures
        if lower.contains("mailer-daemon")
            || lower.contains("delivery status notification (failure)")
            || lower.contains("address not found")
            || lower.contains("user unknown")
            || lower.contains("550 5.1.1")
        {
            return Ok(ClassificationResult {
                classification: ReplyClassification::Bounced,
                confidence: 0.98,
                extracted_links,
                reference_code,
                summary: "SMTP delivery failure / bounced broker email".into(),
                classifier_name: self.name().into(),
            });
        }

        // 2. Statutory-state-only refusal (common for NY adults contacting strict B2B brokers)
        if (lower.contains("only available to residents of")
            || lower.contains("not a resident of california")
            || lower.contains("state of residence does not currently")
            || lower.contains("only process requests from residents of")
            || lower.contains("your state does not have a comprehensive privacy law"))
            && (lower.contains("california")
                || lower.contains("ccpa")
                || lower.contains("new york")
                || lower.contains("resident"))
        {
            return Ok(ClassificationResult {
                classification: ReplyClassification::JurisdictionRestricted,
                confidence: 0.92,
                extracted_links,
                reference_code,
                summary: "Broker declined based on state residency / statutory scope".into(),
                classifier_name: self.name().into(),
            });
        }

        // 3. Verification required (confirmation link or extra verification info)
        if !extracted_links.is_empty()
            && (lower.contains("click the link")
                || lower.contains("verify your email")
                || lower.contains("confirm your email")
                || lower.contains("confirm your request")
                || lower.contains("verify your identity"))
        {
            return Ok(ClassificationResult {
                classification: ReplyClassification::VerificationNeeded,
                confidence: 0.93,
                extracted_links,
                reference_code,
                summary: "Broker requires email/identity verification via link".into(),
                classifier_name: self.name().into(),
            });
        }

        if lower.contains("additional information to verify")
            || lower.contains("unable to verify your identity")
            || lower.contains("please provide your current address")
            || lower.contains("please submit your request through our web form")
        {
            return Ok(ClassificationResult {
                classification: ReplyClassification::VerificationNeeded,
                confidence: 0.84,
                extracted_links,
                reference_code,
                summary: "Broker requested additional verification or web-form submission".into(),
                classifier_name: self.name().into(),
            });
        }

        // 4. No record found
        if lower.contains("no record")
            || lower.contains("unable to locate any personal information")
            || lower.contains("do not hold any personal data")
            || lower.contains("could not find any records matching")
            || lower.contains("not in our database")
        {
            return Ok(ClassificationResult {
                classification: ReplyClassification::NoRecord,
                confidence: 0.90,
                extracted_links,
                reference_code,
                summary: "Broker reports no matching personal record found".into(),
                classifier_name: self.name().into(),
            });
        }

        // 5. Deletion / opt-out completed
        if lower.contains("has been deleted")
            || lower.contains("have deleted your personal")
            || lower.contains("has been removed")
            || lower.contains("added to our suppression list")
            || lower.contains("opt-out request has been completed")
            || lower.contains("successfully opted out")
        {
            return Ok(ClassificationResult {
                classification: ReplyClassification::Removed,
                confidence: 0.92,
                extracted_links,
                reference_code,
                summary: "Broker confirmed deletion or suppression".into(),
                classifier_name: self.name().into(),
            });
        }

        // 6. Auto-acknowledgement / in progress
        if lower.contains("we have received your request")
            || lower.contains("ticket number")
            || lower.contains("within 45 days")
            || lower.contains("within 30 days")
            || lower.contains("currently processing your request")
        {
            return Ok(ClassificationResult {
                classification: ReplyClassification::InProgress,
                confidence: 0.80,
                extracted_links,
                reference_code,
                summary: "Broker acknowledged request and is processing".into(),
                classifier_name: self.name().into(),
            });
        }

        // 7. Ambiguous — ideal candidate for optional LLM fallback or human triage
        Ok(ClassificationResult {
            classification: ReplyClassification::NeedsHumanReview,
            confidence: 0.30,
            extracted_links,
            reference_code,
            summary: "Ambiguous broker reply; review manually or classify with local LLM".into(),
            classifier_name: self.name().into(),
        })
    }
}

/// Runs deterministic rules first; optionally falls back to a secondary classifier (e.g., local LLM)
/// with automatic PII redaction when rule confidence is below `llm_fallback_threshold`.
pub struct CompositeClassifier {
    primary: Arc<dyn ReplyClassifier>,
    fallback: Option<Arc<dyn ReplyClassifier>>,
    llm_fallback_threshold: f32,
    redactor: PiiRedactor,
}

impl CompositeClassifier {
    pub fn rules_only() -> Self {
        Self {
            primary: Arc::new(RuleBasedClassifier),
            fallback: None,
            llm_fallback_threshold: 0.75,
            redactor: PiiRedactor::new(),
        }
    }

    pub fn with_llm_fallback(
        fallback: Arc<dyn ReplyClassifier>,
        threshold: f32,
        redactor: PiiRedactor,
    ) -> Self {
        Self {
            primary: Arc::new(RuleBasedClassifier),
            fallback: Some(fallback),
            llm_fallback_threshold: threshold.clamp(0.0, 1.0),
            redactor,
        }
    }
}

#[async_trait]
impl ReplyClassifier for CompositeClassifier {
    fn name(&self) -> &'static str {
        "composite_classifier"
    }

    async fn classify(&self, reply: &IncomingReply) -> Result<ClassificationResult, ClassifierError> {
        let primary_result = self.primary.classify(reply).await?;
        if primary_result.confidence >= self.llm_fallback_threshold {
            return Ok(primary_result);
        }

        if let Some(fallback) = &self.fallback {
            let scrubbed = IncomingReply {
                from: reply.from.clone(),
                subject: self.redactor.scrub(&reply.subject),
                body_text: self.redactor.scrub(&reply.body_text),
                headers_summary: reply
                    .headers_summary
                    .as_ref()
                    .map(|h| self.redactor.scrub(h)),
            };
            let mut llm_result = fallback.classify(&scrubbed).await?;
            // Preserve links & reference codes extracted deterministically before redaction.
            if llm_result.extracted_links.is_empty() {
                llm_result.extracted_links = primary_result.extracted_links;
            }
            if llm_result.reference_code.is_none() {
                llm_result.reference_code = primary_result.reference_code;
            }
            return Ok(llm_result);
        }

        Ok(primary_result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Address, Jurisdiction};
    use chrono::Utc;
    use std::sync::Mutex;
    use uuid::Uuid;

    struct MockLlmClassifier {
        seen_body: Mutex<String>,
    }

    #[async_trait]
    impl ReplyClassifier for MockLlmClassifier {
        fn name(&self) -> &'static str {
            "mock_ollama_llm"
        }

        async fn classify(
            &self,
            reply: &IncomingReply,
        ) -> Result<ClassificationResult, ClassifierError> {
            *self.seen_body.lock().unwrap() = reply.body_text.clone();
            Ok(ClassificationResult {
                classification: ReplyClassification::Removed,
                confidence: 0.88,
                extracted_links: vec![],
                reference_code: None,
                summary: "LLM interpreted polite prose as completed removal".into(),
                classifier_name: self.name().into(),
            })
        }
    }

    #[tokio::test]
    async fn rules_classify_verification_link_and_ref_code() {
        let clf = RuleBasedClassifier;
        let reply = IncomingReply {
            from: "privacy@examplebroker.com".into(),
            subject: "Re: Data Deletion Request (Ref: ENK-A1B2C3D4)".into(),
            body_text: "Please click the link below to confirm your request:\nhttps://privacy.examplebroker.com/confirm?tok=xyz123.".into(),
            headers_summary: None,
        };
        let res = clf.classify(&reply).await.unwrap();
        assert_eq!(res.classification, ReplyClassification::VerificationNeeded);
        assert_eq!(res.reference_code.as_deref(), Some("ENK-A1B2C3D4"));
        assert_eq!(
            res.extracted_links,
            vec!["https://privacy.examplebroker.com/confirm?tok=xyz123"]
        );
    }

    #[tokio::test]
    async fn rules_detect_ny_jurisdiction_refusal() {
        let clf = RuleBasedClassifier;
        let reply = IncomingReply {
            from: "dsar@b2bdata.example".into(),
            subject: "Your privacy inquiry".into(),
            body_text: "Thank you for contacting us. Deletion requests are only available to residents of California, Virginia, and Colorado under applicable state law.".into(),
            headers_summary: None,
        };
        let res = clf.classify(&reply).await.unwrap();
        assert_eq!(
            res.classification,
            ReplyClassification::JurisdictionRestricted
        );
    }

    #[tokio::test]
    async fn composite_classifier_scrubs_pii_before_llm_fallback() {
        let profile = Profile {
            id: Uuid::new_v4(),
            full_name: "Jane Doe".into(),
            aliases: vec!["J. Doe".into()],
            emails: vec!["jane.doe@gmail.com".into()],
            phones: vec!["212-555-0199".into()],
            addresses: vec![Address {
                street: Some("742 Evergreen Terrace".into()),
                city: "New York".into(),
                state: "NY".into(),
                postal_code: "10001".into(),
                country: "US".into(),
                is_current: true,
            }],
            jurisdiction: Jurisdiction::UsNewYork,
            is_minor: false,
            default_mailbox_id: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };

        let mock_llm = Arc::new(MockLlmClassifier {
            seen_body: Mutex::new(String::new()),
        });
        let composite = CompositeClassifier::with_llm_fallback(
            mock_llm.clone(),
            0.75,
            PiiRedactor::from_profile(&profile),
        );

        let ambiguous_reply = IncomingReply {
            from: "support@broker.example".into(),
            subject: "Regarding ENK-DEADBEEF".into(),
            body_text: "Hi Jane Doe (jane.doe@gmail.com, 212-555-0199, 742 Evergreen Terrace), we took care of everything on our end today.".into(),
            headers_summary: None,
        };

        let res = composite.classify(&ambiguous_reply).await.unwrap();
        assert_eq!(res.classification, ReplyClassification::Removed);
        assert_eq!(res.classifier_name, "mock_ollama_llm");
        assert_eq!(res.reference_code.as_deref(), Some("ENK-DEADBEEF"));

        let llm_input = mock_llm.seen_body.lock().unwrap().clone();
        assert!(!llm_input.contains("Jane Doe"));
        assert!(!llm_input.contains("jane.doe@gmail.com"));
        assert!(!llm_input.contains("212-555-0199"));
        assert!(!llm_input.contains("742 Evergreen Terrace"));
    }
}
