use async_trait::async_trait;
use enkryptos_core::{
    ClassificationResult, ClassifierError, IncomingReply, ReplyClassification, ReplyClassifier,
};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use thiserror::Error;

/// Configuration for an OpenAI-compatible chat completions endpoint
/// (e.g., local Ollama `http://127.0.0.1:11434/v1`, llama.cpp server, or vLLM on Proxmox).
#[derive(Debug, Clone)]
pub struct LlmConfig {
    /// Base URL ending in `/v1` or full `/v1/chat/completions` URL.
    pub base_url: String,
    /// Model identifier (e.g., `llama3.2`, `qwen2.5:7b`, `mistral`).
    pub model: String,
    /// Optional Bearer token (empty/None for local unauthenticated Ollama/llama.cpp).
    pub api_key: Option<String>,
    /// HTTP timeout for inference requests.
    pub timeout_secs: u64,
}

impl LlmConfig {
    pub fn ollama(base_url: impl Into<String>, model: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            model: model.into(),
            api_key: None,
            timeout_secs: 60,
        }
    }

    pub fn completions_endpoint(&self) -> String {
        let trimmed = self.base_url.trim_end_matches('/');
        if trimmed.ends_with("/chat/completions") {
            trimmed.to_string()
        } else if trimmed.ends_with("/v1") {
            format!("{trimmed}/chat/completions")
        } else {
            format!("{trimmed}/v1/chat/completions")
        }
    }
}

#[derive(Debug, Error)]
pub enum LlmError {
    #[error("failed to construct HTTP client: {0}")]
    HttpClient(#[from] reqwest::Error),
}

/// Optional LLM implementation of [`ReplyClassifier`].
///
/// Always pair with [`enkryptos_core::CompositeClassifier::with_llm_fallback`] so
/// [`enkryptos_core::PiiRedactor`] scrubs family PII before text is sent to the LLM.
#[derive(Debug, Clone)]
pub struct OpenAiCompatibleClassifier {
    config: LlmConfig,
    client: Client,
}

impl OpenAiCompatibleClassifier {
    pub fn new(config: LlmConfig) -> Result<Self, LlmError> {
        let client = Client::builder()
            .timeout(Duration::from_secs(config.timeout_secs.max(5)))
            .build()?;
        Ok(Self { config, client })
    }
}

const SYSTEM_PROMPT: &str = r#"You classify data-broker email replies to personal data deletion / opt-out requests.
Return ONLY a single JSON object (no markdown, no explanation) with keys:
- "classification": one of "removed", "no_record", "verification_needed", "in_progress", "jurisdiction_restricted", "bounced", "needs_human_review"
- "confidence": number between 0.0 and 1.0
- "summary": concise one-sentence summary (no PII)

Guidelines:
- Use "removed" when the broker confirms deletion, erasure, or suppression is complete.
- Use "no_record" when the broker says they have no data/record matching the requester.
- Use "verification_needed" when the broker asks the user to click a verification link, fill a web form, or supply extra info.
- Use "jurisdiction_restricted" when the broker refuses because the user's state/country lacks a qualifying privacy law.
- Use "in_progress" for auto-acknowledgements or ticket confirmations promising future processing.
- Use "bounced" for delivery failures.
- Use "needs_human_review" if genuinely unclear."#;

#[derive(Debug, Serialize)]
struct ChatCompletionRequest<'a> {
    model: &'a str,
    temperature: f32,
    messages: Vec<ChatMessage<'a>>,
}

#[derive(Debug, Serialize)]
struct ChatMessage<'a> {
    role: &'a str,
    content: String,
}

#[derive(Debug, Deserialize)]
struct ChatCompletionResponse {
    choices: Vec<ChatChoice>,
}

#[derive(Debug, Deserialize)]
struct ChatChoice {
    message: ChatChoiceMessage,
}

#[derive(Debug, Deserialize)]
struct ChatChoiceMessage {
    content: Option<String>,
}

#[derive(Debug, Deserialize)]
struct LlmClassificationPayload {
    classification: String,
    confidence: f32,
    summary: String,
}

/// Parse strict or markdown-fenced JSON returned by an OpenAI-compatible LLM.
pub fn parse_llm_json(raw: &str, model_name: &str) -> Result<ClassificationResult, ClassifierError> {
    let trimmed = raw.trim();
    let json_slice = extract_json_object(trimmed).ok_or_else(|| {
        ClassifierError::Backend(format!(
            "LLM response did not contain a JSON object: `{}`",
            truncate(trimmed, 120)
        ))
    })?;

    let parsed: LlmClassificationPayload = serde_json::from_str(json_slice).map_err(|e| {
        ClassifierError::Backend(format!("failed to parse LLM JSON payload: {e}"))
    })?;

    let classification = match parsed.classification.trim().to_ascii_lowercase().as_str() {
        "removed" => ReplyClassification::Removed,
        "no_record" => ReplyClassification::NoRecord,
        "verification_needed" => ReplyClassification::VerificationNeeded,
        "in_progress" => ReplyClassification::InProgress,
        "jurisdiction_restricted" => ReplyClassification::JurisdictionRestricted,
        "bounced" => ReplyClassification::Bounced,
        _ => ReplyClassification::NeedsHumanReview,
    };

    Ok(ClassificationResult {
        classification,
        confidence: parsed.confidence.clamp(0.0, 1.0),
        extracted_links: Vec::new(),
        reference_code: None,
        summary: parsed.summary.trim().to_string(),
        classifier_name: format!("llm:{model_name}"),
    })
}

fn extract_json_object(s: &str) -> Option<&str> {
    let start = s.find('{')?;
    let end = s.rfind('}')?;
    if end >= start {
        Some(&s[start..=end])
    } else {
        None
    }
}

fn truncate(s: &str, max_chars: usize) -> String {
    let mut out: String = s.chars().take(max_chars).collect();
    if s.chars().count() > max_chars {
        out.push_str("...");
    }
    out
}

#[async_trait]
impl ReplyClassifier for OpenAiCompatibleClassifier {
    fn name(&self) -> &'static str {
        "openai_compatible_llm"
    }

    async fn classify(&self, reply: &IncomingReply) -> Result<ClassificationResult, ClassifierError> {
        let user_prompt = format!(
            "From: {}\nSubject: {}\n\nBody:\n{}",
            reply.from,
            reply.subject,
            truncate(&reply.body_text, 4000)
        );

        let payload = ChatCompletionRequest {
            model: &self.config.model,
            temperature: 0.0,
            messages: vec![
                ChatMessage {
                    role: "system",
                    content: SYSTEM_PROMPT.to_string(),
                },
                ChatMessage {
                    role: "user",
                    content: user_prompt,
                },
            ],
        };

        let endpoint = self.config.completions_endpoint();
        let mut req = self.client.post(&endpoint).json(&payload);
        if let Some(key) = &self.config.api_key {
            if !key.trim().is_empty() {
                req = req.bearer_auth(key.trim());
            }
        }

        let resp = req
            .send()
            .await
            .map_err(|e| ClassifierError::Backend(format!("HTTP request to {endpoint} failed: {e}")))?;

        let status = resp.status();
        if !status.is_success() {
            let err_body = resp.text().await.unwrap_or_default();
            return Err(ClassifierError::Backend(format!(
                "LLM endpoint returned HTTP {status}: {}",
                truncate(&err_body, 200)
            )));
        }

        let body: ChatCompletionResponse = resp.json().await.map_err(|e| {
            ClassifierError::Backend(format!("invalid OpenAI chat completion response: {e}"))
        })?;

        let content = body
            .choices
            .into_iter()
            .next()
            .and_then(|c| c.message.content)
            .ok_or_else(|| ClassifierError::Backend("LLM returned empty choices".into()))?;

        tracing::debug!(model = %self.config.model, "classified ambiguous broker reply via LLM");
        parse_llm_json(&content, &self.config.model)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn endpoint_normalization_handles_ollama_and_full_urls() {
        assert_eq!(
            LlmConfig::ollama("http://127.0.0.1:11434", "llama3.2").completions_endpoint(),
            "http://127.0.0.1:11434/v1/chat/completions"
        );
        assert_eq!(
            LlmConfig::ollama("http://127.0.0.1:11434/v1/", "llama3.2").completions_endpoint(),
            "http://127.0.0.1:11434/v1/chat/completions"
        );
        assert_eq!(
            LlmConfig::ollama("http://127.0.0.1:11434/v1/chat/completions", "llama3.2")
                .completions_endpoint(),
            "http://127.0.0.1:11434/v1/chat/completions"
        );
    }

    #[test]
    fn parses_plain_and_fenced_json_responses() {
        let fenced = "```json\n{\"classification\":\"removed\",\"confidence\":0.91,\"summary\":\"Broker confirmed erasure.\"}\n```";
        let res = parse_llm_json(fenced, "llama3.2").unwrap();
        assert_eq!(res.classification, ReplyClassification::Removed);
        assert!((res.confidence - 0.91).abs() < 0.001);
        assert_eq!(res.classifier_name, "llm:llama3.2");
    }

    #[tokio::test]
    async fn calls_local_openai_compatible_server_end_to_end() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = socket.read(&mut buf).await.unwrap();
            let body = r#"{"choices":[{"message":{"content":"{\"classification\":\"no_record\",\"confidence\":0.87,\"summary\":\"No matching consumer data found.\"}"}}]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            socket.write_all(resp.as_bytes()).await.unwrap();
        });

        let cfg = LlmConfig::ollama(format!("http://{addr}/v1"), "llama3.2");
        let clf = OpenAiCompatibleClassifier::new(cfg).unwrap();
        let reply = IncomingReply {
            from: "privacy@broker.example".into(),
            subject: "Update on your request".into(),
            body_text: "We checked our systems and came up empty for your name.".into(),
            headers_summary: None,
        };

        let result = clf.classify(&reply).await.unwrap();
        server.await.unwrap();

        assert_eq!(result.classification, ReplyClassification::NoRecord);
        assert_eq!(result.classifier_name, "llm:llama3.2");
        assert!(result.confidence > 0.85);
    }
}
