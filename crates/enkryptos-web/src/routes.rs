use crate::security::{
    build_session_cookie, clear_session_cookie, constant_time_eq, extract_session_cookie,
    is_https_request, random_hex_token, safe_http_url, safe_relative_path,
};
use crate::{AppState, Session};
use axum::{
    Json,
    extract::{Form, Multipart, Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{Html, IntoResponse, Redirect, Response},
};
use chrono::{Duration, Utc};
use enkryptos_core::{
    Address, AuthMechanism, Broker, BrokerChannel, Jurisdiction, MailboxConfig, PiiField, Profile,
    ReplyClassifier, RequestStatus, Tier, VerificationMethod, federal_opt_out_checklist,
};
use enkryptos_llm::OpenAiCompatibleClassifier;
use enkryptos_mail::{
    DispatchEngine, DispatchItemOutcome, DispatchOptions, PollOptions, ReplySyncEngine,
};
use enkryptos_registry::{import_ca_cppa_csv_str, load_brokers_from_dir};
use enkryptos_templates::DisclosureStage;
use enkryptos_vault::{MaintenancePolicy, Vault};
use minijinja::context;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use uuid::Uuid;
use zeroize::Zeroizing;

const APP_CSS: &str = include_str!("../assets/app.css");
const APP_JS: &str = include_str!("../assets/app.js");

const ALL_STATUSES: &[&str] = &[
    "queued",
    "sent",
    "verification_needed",
    "in_progress",
    "removed",
    "no_record",
    "jurisdiction_restricted",
    "bounced",
    "overdue",
    "non_compliant",
    "recheck_due",
];

fn render_html(
    state: &AppState,
    template_name: &str,
    ctx: minijinja::Value,
) -> Response {
    match state.templates.get_template(template_name) {
        Ok(tmpl) => match tmpl.render(ctx) {
            Ok(body) => Html(body).into_response(),
            Err(err) => {
                tracing::error!(template = template_name, error = %err, "template render failed");
                (StatusCode::INTERNAL_SERVER_ERROR, "Template render error").into_response()
            }
        },
        Err(err) => {
            tracing::error!(template = template_name, error = %err, "template lookup failed");
            (StatusCode::INTERNAL_SERVER_ERROR, "Template not found").into_response()
        }
    }
}

fn percent_encode_param(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push_str(&format!("{byte:02X}"));
        }
    }
    out
}

fn redirect_with_flash(path: &str, notice: Option<&str>, error: Option<&str>) -> Response {
    let sep = if path.contains('?') { '&' } else { '?' };
    let target = if let Some(msg) = notice {
        format!("{path}{sep}notice={}", percent_encode_param(msg))
    } else if let Some(msg) = error {
        format!("{path}{sep}error={}", percent_encode_param(msg))
    } else {
        path.to_string()
    };
    Redirect::to(&target).into_response()
}

async fn require_session(state: &AppState, headers: &HeaderMap) -> Option<Session> {
    let token = extract_session_cookie(headers)?;
    let now = Utc::now();
    let sess = {
        let map = state.sessions.read().await;
        map.get(&token).cloned()
    }?;
    if sess.expires_at <= now {
        let mut map = state.sessions.write().await;
        map.remove(&token);
        return None;
    }
    let vault_unlocked = state.vault.lock().await.is_some();
    if !vault_unlocked {
        return None;
    }
    Some(sess)
}

fn verify_csrf(session: &Session, submitted: &str) -> bool {
    !submitted.is_empty() && constant_time_eq(&session.csrf_token, submitted)
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    locked: bool,
}

pub async fn health(State(state): State<AppState>) -> impl IntoResponse {
    let locked = state.vault.lock().await.is_none();
    Json(HealthResponse {
        status: "ok",
        locked,
    })
}

pub async fn asset_css() -> Response {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        APP_CSS,
    )
        .into_response()
}

pub async fn asset_js() -> Response {
    (
        [(header::CONTENT_TYPE, "application/javascript; charset=utf-8")],
        APP_JS,
    )
        .into_response()
}

#[derive(Deserialize, Default)]
pub struct FlashQuery {
    pub notice: Option<String>,
    pub error: Option<String>,
}

pub async fn unlock_get(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<FlashQuery>,
) -> Response {
    if require_session(&state, &headers).await.is_some() {
        return Redirect::to("/").into_response();
    }
    let needs_init = !state.config.vault_path.exists();
    render_html(
        &state,
        "unlock.html",
        context! {
            show_nav => false,
            active_nav => "",
            csrf_token => "",
            needs_init => needs_init,
            vault_path => state.config.vault_path.display().to_string(),
            notice => query.notice,
            error => query.error,
        },
    )
}

#[derive(Deserialize)]
pub struct UnlockForm {
    passphrase: String,
    confirm_passphrase: Option<String>,
}

pub async fn unlock_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<UnlockForm>,
) -> Response {
    let passphrase = Zeroizing::new(form.passphrase);
    let confirm = form.confirm_passphrase.map(Zeroizing::new);
    let vault_path = state.config.vault_path.clone();
    let needs_init = !vault_path.exists();

    if let Some(retry_secs) = state
        .unlock_throttle
        .lock()
        .await
        .check(tokio::time::Instant::now())
    {
        let mut resp = (
            StatusCode::TOO_MANY_REQUESTS,
            render_html_body(
                &state,
                "unlock.html",
                context! {
                    show_nav => false,
                    active_nav => "",
                    csrf_token => "",
                    needs_init => needs_init,
                    vault_path => vault_path.display().to_string(),
                    notice => Option::<String>::None,
                    error => Some(format!("Too many failed unlock attempts. Try again in {retry_secs}s.")),
                },
            ),
        )
            .into_response();
        if let Ok(hv) = HeaderValue::from_str(&retry_secs.to_string()) {
            resp.headers_mut().insert(header::RETRY_AFTER, hv);
        }
        return resp;
    }

    if passphrase.len() < 8 {
        return (
            StatusCode::BAD_REQUEST,
            render_html_body(
                &state,
                "unlock.html",
                context! {
                    show_nav => false,
                    active_nav => "",
                    csrf_token => "",
                    needs_init => needs_init,
                    vault_path => vault_path.display().to_string(),
                    notice => Option::<String>::None,
                    error => Some("Passphrase must be at least 8 characters."),
                },
            ),
        )
            .into_response();
    }

    if needs_init && confirm.as_deref().map(String::as_str) != Some(passphrase.as_str()) {
        return (
            StatusCode::BAD_REQUEST,
            render_html_body(
                &state,
                "unlock.html",
                context! {
                    show_nav => false,
                    active_nav => "",
                    csrf_token => "",
                    needs_init => needs_init,
                    vault_path => vault_path.display().to_string(),
                    notice => Option::<String>::None,
                    error => Some("Passphrases do not match."),
                },
            ),
        )
            .into_response();
    }

    // Always verify passphrase via Argon2id on blocking thread even if another session already unlocked.
    let pass_for_open = Zeroizing::new(passphrase.as_str().to_string());
    let path_for_open = vault_path.clone();
    let open_res = tokio::task::spawn_blocking(move || {
        if needs_init {
            Vault::init(&path_for_open, &pass_for_open)
        } else {
            Vault::open(&path_for_open, &pass_for_open)
        }
    })
    .await;

    let opened_vault = match open_res {
        Ok(Ok(v)) => {
            state.unlock_throttle.lock().await.reset();
            v
        }
        Ok(Err(err)) => {
            state
                .unlock_throttle
                .lock()
                .await
                .record_failure(tokio::time::Instant::now());
            tracing::warn!(error = %err, "vault unlock/init rejected");
            return (
                StatusCode::UNAUTHORIZED,
                render_html_body(
                    &state,
                    "unlock.html",
                    context! {
                        show_nav => false,
                        active_nav => "",
                        csrf_token => "",
                        needs_init => needs_init,
                        vault_path => vault_path.display().to_string(),
                        notice => Option::<String>::None,
                        error => Some("Invalid passphrase or unable to open encrypted vault."),
                    },
                ),
            )
                .into_response();
        }
        Err(err) => {
            tracing::error!(error = %err, "blocking unlock task panicked");
            return (StatusCode::INTERNAL_SERVER_ERROR, "Unlock worker error").into_response();
        }
    };

    let session_id = random_hex_token(32);
    let csrf_token = random_hex_token(32);
    let expires_at = Utc::now() + Duration::seconds(state.config.session_timeout_secs as i64);

    // Hold `vault -> sessions` lock order atomically so `VaultLockedImpliesNoSessions`
    // in `specs/VaultSession.tla` holds against concurrent `lock_post` calls.
    {
        let mut vault_guard = state.vault.lock().await;
        if vault_guard.is_none() {
            *vault_guard = Some(opened_vault);
        }
        let mut sessions = state.sessions.write().await;
        sessions.retain(|_, s| s.expires_at > Utc::now());
        sessions.insert(
            session_id.clone(),
            Session {
                csrf_token,
                expires_at,
            },
        );
    }

    let secure = is_https_request(&headers, state.config.secure_cookies);
    let mut resp = Redirect::to("/").into_response();
    resp.headers_mut().append(
        header::SET_COOKIE,
        build_session_cookie(&session_id, state.config.session_timeout_secs, secure),
    );
    resp
}

fn render_html_body(state: &AppState, template_name: &str, ctx: minijinja::Value) -> Html<String> {
    let html = state
        .templates
        .get_template(template_name)
        .and_then(|t| t.render(ctx))
        .unwrap_or_else(|_| "Template render error".to_string());
    Html(html)
}

#[derive(Deserialize)]
pub struct CsrfOnlyForm {
    csrf_token: String,
}

pub async fn lock_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    let Some(session) = require_session(&state, &headers).await else {
        return Redirect::to("/unlock").into_response();
    };
    if !verify_csrf(&session, &form.csrf_token) {
        return (StatusCode::FORBIDDEN, "Invalid CSRF token").into_response();
    }

    // Hold `vault -> sessions` lock order atomically so `VaultLockedImpliesNoSessions`
    // in `specs/VaultSession.tla` holds against concurrent `unlock_post` calls.
    {
        let mut vault_guard = state.vault.lock().await;
        *vault_guard = None;
        state.sessions.write().await.clear();
    }

    let secure = is_https_request(&headers, state.config.secure_cookies);
    let mut resp = Redirect::to("/unlock?notice=Vault+locked.").into_response();
    resp.headers_mut()
        .append(header::SET_COOKIE, clear_session_cookie(secure));
    resp.headers_mut().insert(
        header::HeaderName::from_static("clear-site-data"),
        HeaderValue::from_static("\"cookies\", \"storage\", \"cache\""),
    );
    resp
}

#[derive(Serialize)]
struct ProfileCardView {
    id: String,
    full_name: String,
    primary_email: String,
    jurisdiction: String,
    is_minor: bool,
    template_key: &'static str,
    mailbox_label: String,
    queued: usize,
    sent: usize,
    verification_needed: usize,
    done: usize,
    restricted: usize,
}

#[derive(Serialize)]
struct MailboxView {
    id: String,
    label: String,
    email_address: String,
    daily_send_limit: u16,
}

pub async fn dashboard(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<FlashQuery>,
) -> Response {
    let Some(session) = require_session(&state, &headers).await else {
        return Redirect::to("/unlock").into_response();
    };

    let (stats, profiles, mailboxes, requests) = {
        let guard = state.vault.lock().await;
        let Some(vault) = guard.as_ref() else {
            return Redirect::to("/unlock").into_response();
        };
        let stats = vault.stats().unwrap_or_default();
        let profiles = vault.list_profiles().unwrap_or_default();
        let mailboxes = vault.list_mailboxes().unwrap_or_default();
        let requests = vault.list_requests(None, None).unwrap_or_default();
        (stats, profiles, mailboxes, requests)
    };

    let mb_labels: HashMap<Uuid, String> = mailboxes
        .iter()
        .map(|m| (m.id, m.label.clone()))
        .collect();

    let profile_views: Vec<ProfileCardView> = profiles
        .iter()
        .map(|p| {
            let mut queued = 0;
            let mut sent = 0;
            let mut verification_needed = 0;
            let mut done = 0;
            let mut restricted = 0;
            for r in requests.iter().filter(|r| r.profile_id == p.id) {
                match r.status {
                    RequestStatus::Queued => queued += 1,
                    RequestStatus::Sent | RequestStatus::InProgress => sent += 1,
                    RequestStatus::VerificationNeeded => verification_needed += 1,
                    RequestStatus::Removed | RequestStatus::NoRecord => done += 1,
                    RequestStatus::JurisdictionRestricted => restricted += 1,
                    _ => {}
                }
            }
            let mailbox_label = p
                .default_mailbox_id
                .and_then(|id| mb_labels.get(&id).cloned())
                .unwrap_or_else(|| {
                    if mailboxes.len() == 1 {
                        format!("{} (auto)", mailboxes[0].label)
                    } else {
                        "Unassigned".to_string()
                    }
                });
            ProfileCardView {
                id: p.id.to_string(),
                full_name: p.full_name.clone(),
                primary_email: p.emails.first().cloned().unwrap_or_default(),
                jurisdiction: p.jurisdiction.to_string(),
                is_minor: p.is_minor,
                template_key: p.jurisdiction.default_template_key(p.is_minor),
                mailbox_label,
                queued,
                sent,
                verification_needed,
                done,
                restricted,
            }
        })
        .collect();

    let mailbox_views: Vec<MailboxView> = mailboxes
        .iter()
        .map(|m| MailboxView {
            id: m.id.to_string(),
            label: m.label.clone(),
            email_address: m.email_address.clone(),
            daily_send_limit: m.daily_send_limit,
        })
        .collect();

    let count_st = |k: &str| *stats.request_counts_by_status.get(k).unwrap_or(&0);
    let sent_count = count_st("sent") + count_st("in_progress");
    let verification_needed_count = count_st("verification_needed");
    let removed_count = count_st("removed") + count_st("no_record");
    let restricted_count = count_st("jurisdiction_restricted");
    let attention_count = count_st("overdue") + count_st("bounced") + count_st("non_compliant");

    render_html(
        &state,
        "dashboard.html",
        context! {
            show_nav => true,
            active_nav => "dashboard",
            csrf_token => session.csrf_token,
            notice => query.notice,
            error => query.error,
            stats => stats,
            sent_count => sent_count,
            verification_needed_count => verification_needed_count,
            removed_count => removed_count,
            restricted_count => restricted_count,
            attention_count => attention_count,
            profiles => profile_views,
            mailboxes => mailbox_views,
            llm_configured => state.config.llm_config.is_some(),
        },
    )
}

#[derive(Deserialize, Default)]
pub struct QueueQuery {
    pub profile_id: Option<Uuid>,
    pub notice: Option<String>,
    pub error: Option<String>,
}

#[derive(Serialize)]
struct CopyFieldView {
    label: &'static str,
    value: String,
    dom_id: String,
}

#[derive(Serialize)]
struct QueueItemView {
    reference_code: String,
    broker_name: String,
    profile_name: String,
    tier: u8,
    status: String,
    expected_sla_days: u16,
    opt_out_url: Option<String>,
    web_form_notes: Option<String>,
    verification_methods: Vec<String>,
    fields: Vec<CopyFieldView>,
}

fn format_verification_method(m: &VerificationMethod) -> String {
    match m {
        VerificationMethod::None => "No Verification".into(),
        VerificationMethod::EmailLink => "Email Link".into(),
        VerificationMethod::Captcha => "CAPTCHA".into(),
        VerificationMethod::SmsOrCall => "SMS / Call".into(),
        VerificationMethod::ProfileLookup => "Profile Lookup".into(),
        VerificationMethod::IdRedacted => "Redacted ID".into(),
    }
}

/// Build strictly minimal copyable fields declared in `broker.required_fields.initial`.
fn minimal_queue_fields(
    profile: &Profile,
    broker: &Broker,
    reference_code: &str,
) -> Vec<CopyFieldView> {
    let current_addr = profile
        .addresses
        .iter()
        .find(|a| a.is_current)
        .or_else(|| profile.addresses.first());

    let mut out = Vec::new();
    for (idx, field) in broker.required_fields.initial.iter().enumerate() {
        let entry: Option<(&'static str, String)> = match field {
            PiiField::FullName => Some(profile.full_name.as_str())
                .filter(|s| !s.trim().is_empty())
                .map(|s| ("Full Name", s.to_string())),
            PiiField::Email => profile.emails.first().map(|e| ("Email", e.clone())),
            PiiField::Phone => profile.phones.first().map(|p| ("Phone", p.clone())),
            PiiField::StreetAddress => current_addr
                .and_then(|a| a.street.as_ref())
                .filter(|s| !s.trim().is_empty())
                .map(|s| ("Street Address", s.clone())),
            PiiField::City => current_addr
                .filter(|a| !a.city.trim().is_empty())
                .map(|a| ("City", a.city.clone())),
            PiiField::State => current_addr
                .filter(|a| !a.state.trim().is_empty())
                .map(|a| ("State", a.state.clone())),
            PiiField::PostalCode => current_addr
                .filter(|a| !a.postal_code.trim().is_empty())
                .map(|a| ("Postal Code", a.postal_code.clone())),
            PiiField::ListingUrl | PiiField::BirthYear => None,
        };
        if let Some((label, value)) = entry {
            out.push(CopyFieldView {
                label,
                value,
                dom_id: format!("pii-{reference_code}-{idx}"),
            });
        }
    }
    out
}

#[derive(Serialize)]
struct ProfileOption {
    id: String,
    full_name: String,
}

pub async fn queue_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<QueueQuery>,
) -> Response {
    let Some(session) = require_session(&state, &headers).await else {
        return Redirect::to("/unlock").into_response();
    };

    let (profiles, brokers, requests) = {
        let guard = state.vault.lock().await;
        let Some(vault) = guard.as_ref() else {
            return Redirect::to("/unlock").into_response();
        };
        let profiles = vault.list_profiles().unwrap_or_default();
        let brokers = vault.list_brokers(None).unwrap_or_default();
        let requests = vault
            .list_requests(query.profile_id, None)
            .unwrap_or_default();
        (profiles, brokers, requests)
    };

    let profile_map: HashMap<Uuid, &Profile> = profiles.iter().map(|p| (p.id, p)).collect();
    let broker_map: HashMap<&str, &Broker> = brokers.iter().map(|b| (b.id.as_str(), b)).collect();

    let mut items: Vec<(u8, String, QueueItemView)> = Vec::new();
    for req in &requests {
        if !matches!(
            req.status,
            RequestStatus::Queued | RequestStatus::VerificationNeeded
        ) {
            continue;
        }
        let Some(broker) = broker_map.get(req.broker_id.as_str()).copied() else {
            continue;
        };
        let Some(profile) = profile_map.get(&req.profile_id).copied() else {
            continue;
        };

        let web_form = broker.channels.iter().find_map(|c| match c {
            BrokerChannel::WebForm { url, notes } => Some((url.as_str(), notes.as_deref())),
            _ => None,
        });
        let Some((url, wf_notes)) = web_form else {
            continue;
        };

        let safe_url = safe_http_url(url).map(str::to_string);
        let fields = minimal_queue_fields(profile, broker, &req.reference_code);
        let verification_methods = broker
            .verification_methods
            .iter()
            .map(format_verification_method)
            .collect();

        let tier_num = u8::from(broker.tier);
        items.push((
            tier_num,
            broker.name.clone(),
            QueueItemView {
                reference_code: req.reference_code.clone(),
                broker_name: broker.name.clone(),
                profile_name: profile.full_name.clone(),
                tier: tier_num,
                status: req.status.to_string(),
                expected_sla_days: broker.expected_sla_days,
                opt_out_url: safe_url,
                web_form_notes: wf_notes.map(str::to_string),
                verification_methods,
                fields,
            },
        ));
    }

    items.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let views: Vec<QueueItemView> = items.into_iter().map(|(_, _, v)| v).collect();
    let profile_options: Vec<ProfileOption> = profiles
        .iter()
        .map(|p| ProfileOption {
            id: p.id.to_string(),
            full_name: p.full_name.clone(),
        })
        .collect();
    let selected_id = query.profile_id.map(|id| id.to_string()).unwrap_or_default();
    let return_to = if selected_id.is_empty() {
        "/queue".to_string()
    } else {
        format!("/queue?profile_id={selected_id}")
    };

    render_html(
        &state,
        "queue.html",
        context! {
            show_nav => true,
            active_nav => "queue",
            csrf_token => session.csrf_token,
            notice => query.notice,
            error => query.error,
            profiles => profile_options,
            selected_profile_id => selected_id,
            return_to => return_to,
            items => views,
        },
    )
}

#[derive(Deserialize)]
pub struct QueueSubmittedForm {
    csrf_token: String,
    note: Option<String>,
    return_to: Option<String>,
}

pub async fn queue_mark_submitted(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(reference_code): Path<String>,
    Form(form): Form<QueueSubmittedForm>,
) -> Response {
    let Some(session) = require_session(&state, &headers).await else {
        return Redirect::to("/unlock").into_response();
    };
    if !verify_csrf(&session, &form.csrf_token) {
        return (StatusCode::FORBIDDEN, "Invalid CSRF token").into_response();
    }

    let back = safe_relative_path(form.return_to.as_deref(), "/queue");
    let result = {
        let guard = state.vault.lock().await;
        let Some(vault) = guard.as_ref() else {
            return Redirect::to("/unlock").into_response();
        };
        let sla_days = vault
            .find_request_by_reference(&reference_code)
            .ok()
            .flatten()
            .and_then(|req| vault.get_broker(&req.broker_id).ok().flatten())
            .map(|b| b.expected_sla_days)
            .unwrap_or(14);
        vault.mark_web_form_submitted(&reference_code, sla_days, form.note)
    };

    match result {
        Ok(req) => redirect_with_flash(
            &back,
            Some(&format!("Marked {} ({}) as submitted.", req.broker_id, req.reference_code)),
            None,
        ),
        Err(err) => redirect_with_flash(&back, None, Some(&format!("Could not mark submitted: {err}"))),
    }
}

#[derive(Deserialize, Default)]
pub struct InboxQuery {
    pub classification: Option<String>,
    pub notice: Option<String>,
    pub error: Option<String>,
}

#[derive(Serialize)]
struct ReplyCardView {
    from_address: String,
    subject: String,
    received_at: String,
    matched_reference_code: Option<String>,
    matched_broker_id: Option<String>,
    classification: String,
    confidence_pct: u32,
    classifier_name: String,
    summary: String,
    safe_links: Vec<String>,
    body_text: String,
    is_verification_needed: bool,
}

pub async fn inbox_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<InboxQuery>,
) -> Response {
    let Some(session) = require_session(&state, &headers).await else {
        return Redirect::to("/unlock").into_response();
    };

    let selected_clf = query
        .classification
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let (replies, req_statuses) = {
        let guard = state.vault.lock().await;
        let Some(vault) = guard.as_ref() else {
            return Redirect::to("/unlock").into_response();
        };
        let replies = vault
            .list_received_replies(selected_clf, 100)
            .unwrap_or_default();
        let req_statuses: HashMap<String, RequestStatus> = vault
            .list_requests(None, None)
            .unwrap_or_default()
            .into_iter()
            .map(|r| (r.reference_code, r.status))
            .collect();
        (replies, req_statuses)
    };

    let views: Vec<ReplyCardView> = replies
        .into_iter()
        .map(|r| {
            let safe_links = r
                .extracted_links
                .iter()
                .filter_map(|u| safe_http_url(u).map(str::to_string))
                .collect();
            let is_verification_needed = r
                .matched_reference_code
                .as_deref()
                .and_then(|rc| req_statuses.get(rc))
                .map(|st| *st == RequestStatus::VerificationNeeded)
                .unwrap_or(false);
            ReplyCardView {
                from_address: r.from_address,
                subject: r.subject,
                received_at: r.received_at.format("%Y-%m-%d %H:%M UTC").to_string(),
                matched_reference_code: r.matched_reference_code,
                matched_broker_id: r.matched_broker_id,
                classification: r.classification,
                confidence_pct: (r.confidence * 100.0).round() as u32,
                classifier_name: r.classifier_name,
                summary: r.summary,
                safe_links,
                body_text: r.body_text,
                is_verification_needed,
            }
        })
        .collect();

    let selected_str = selected_clf.unwrap_or("").to_string();
    let return_to = if selected_str.is_empty() {
        "/inbox".to_string()
    } else {
        format!("/inbox?classification={}", percent_encode_param(&selected_str))
    };

    render_html(
        &state,
        "inbox.html",
        context! {
            show_nav => true,
            active_nav => "inbox",
            csrf_token => session.csrf_token,
            notice => query.notice,
            error => query.error,
            selected_classification => selected_str,
            return_to => return_to,
            llm_configured => state.config.llm_config.is_some(),
            replies => views,
        },
    )
}

#[derive(Deserialize, Default)]
pub struct RequestsQuery {
    pub profile_id: Option<String>,
    pub status: Option<String>,
    pub notice: Option<String>,
    pub error: Option<String>,
}

#[derive(Serialize)]
struct RequestRowView {
    broker_name: String,
    reference_code: String,
    profile_name: String,
    status: String,
    attempt_count: u32,
    next_action_date: String,
    allowed_statuses: Vec<&'static str>,
}

pub async fn requests_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<RequestsQuery>,
) -> Response {
    let Some(session) = require_session(&state, &headers).await else {
        return Redirect::to("/unlock").into_response();
    };

    let pid_filter = query
        .profile_id
        .as_deref()
        .filter(|s| !s.is_empty())
        .and_then(|s| Uuid::parse_str(s).ok());
    let status_filter = query
        .status
        .as_deref()
        .filter(|s| !s.is_empty())
        .and_then(RequestStatus::parse_str);

    let (profiles, brokers, requests) = {
        let guard = state.vault.lock().await;
        let Some(vault) = guard.as_ref() else {
            return Redirect::to("/unlock").into_response();
        };
        let profiles = vault.list_profiles().unwrap_or_default();
        let brokers = vault.list_brokers(None).unwrap_or_default();
        let requests = vault
            .list_requests(pid_filter, status_filter)
            .unwrap_or_default();
        (profiles, brokers, requests)
    };

    let profile_names: HashMap<Uuid, String> = profiles
        .iter()
        .map(|p| (p.id, p.full_name.clone()))
        .collect();
    let broker_names: HashMap<String, String> = brokers
        .iter()
        .map(|b| (b.id.clone(), b.name.clone()))
        .collect();

    let rows: Vec<RequestRowView> = requests
        .into_iter()
        .map(|r| {
            let allowed_statuses: Vec<&'static str> = ALL_STATUSES
                .iter()
                .copied()
                .filter(|st| {
                    RequestStatus::parse_str(st)
                        .map(|next| r.status.can_transition_to(next))
                        .unwrap_or(false)
                })
                .collect();
            RequestRowView {
                broker_name: broker_names
                    .get(&r.broker_id)
                    .cloned()
                    .unwrap_or_else(|| r.broker_id.clone()),
                reference_code: r.reference_code,
                profile_name: profile_names
                    .get(&r.profile_id)
                    .cloned()
                    .unwrap_or_else(|| r.profile_id.to_string()),
                status: r.status.to_string(),
                attempt_count: r.attempt_count,
                next_action_date: r
                    .next_action_at
                    .map(|d| d.format("%Y-%m-%d").to_string())
                    .unwrap_or_else(|| "-".to_string()),
                allowed_statuses,
            }
        })
        .collect();

    let profile_options: Vec<ProfileOption> = profiles
        .iter()
        .map(|p| ProfileOption {
            id: p.id.to_string(),
            full_name: p.full_name.clone(),
        })
        .collect();

    let selected_pid = query.profile_id.unwrap_or_default();
    let selected_st = query.status.unwrap_or_default();
    let return_to = match (selected_pid.is_empty(), selected_st.is_empty()) {
        (true, true) => "/requests".to_string(),
        (false, true) => format!("/requests?profile_id={selected_pid}"),
        (true, false) => format!("/requests?status={}", percent_encode_param(&selected_st)),
        (false, false) => format!(
            "/requests?profile_id={selected_pid}&status={}",
            percent_encode_param(&selected_st)
        ),
    };

    render_html(
        &state,
        "requests.html",
        context! {
            show_nav => true,
            active_nav => "requests",
            csrf_token => session.csrf_token,
            notice => query.notice,
            error => query.error,
            profiles => profile_options,
            selected_profile_id => selected_pid,
            selected_status => selected_st,
            all_statuses => ALL_STATUSES,
            return_to => return_to,
            rows => rows,
        },
    )
}

#[derive(Deserialize)]
pub struct QueueTierForm {
    csrf_token: String,
    profile_id: Uuid,
    tier: u8,
}

pub async fn requests_queue_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<QueueTierForm>,
) -> Response {
    let Some(session) = require_session(&state, &headers).await else {
        return Redirect::to("/unlock").into_response();
    };
    if !verify_csrf(&session, &form.csrf_token) {
        return (StatusCode::FORBIDDEN, "Invalid CSRF token").into_response();
    }

    let Ok(tier) = Tier::try_from(form.tier) else {
        return redirect_with_flash("/", None, Some("Invalid tier selected."));
    };

    let result = {
        let mut guard = state.vault.lock().await;
        let Some(vault) = guard.as_mut() else {
            return Redirect::to("/unlock").into_response();
        };
        vault.queue_requests_for_tier(form.profile_id, tier)
    };

    match result {
        Ok(added) => redirect_with_flash(
            "/",
            Some(&format!("Queued {added} new Tier-{} request(s).", form.tier)),
            None,
        ),
        Err(err) => redirect_with_flash("/", None, Some(&format!("Queue error: {err}"))),
    }
}

#[derive(Deserialize)]
pub struct TransitionForm {
    csrf_token: String,
    status: String,
    note: Option<String>,
    return_to: Option<String>,
}

pub async fn request_transition_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(reference_code): Path<String>,
    Form(form): Form<TransitionForm>,
) -> Response {
    let Some(session) = require_session(&state, &headers).await else {
        return Redirect::to("/unlock").into_response();
    };
    if !verify_csrf(&session, &form.csrf_token) {
        return (StatusCode::FORBIDDEN, "Invalid CSRF token").into_response();
    }

    let back = safe_relative_path(form.return_to.as_deref(), "/requests");
    let Some(next) = RequestStatus::parse_str(&form.status) else {
        return redirect_with_flash(&back, None, Some("Unknown target status."));
    };

    let result = {
        let guard = state.vault.lock().await;
        let Some(vault) = guard.as_ref() else {
            return Redirect::to("/unlock").into_response();
        };
        vault.transition_request_by_ref(&reference_code, next, form.note)
    };

    match result {
        Ok(req) => redirect_with_flash(
            &back,
            Some(&format!("Updated {} to {}.", req.reference_code, req.status)),
            None,
        ),
        Err(err) => redirect_with_flash(&back, None, Some(&format!("Transition rejected: {err}"))),
    }
}

#[derive(Deserialize, Default)]
pub struct ChecklistQuery {
    pub profile_id: Option<Uuid>,
    pub notice: Option<String>,
    pub error: Option<String>,
}

#[derive(Serialize)]
struct ChecklistItemView {
    id: &'static str,
    name: &'static str,
    safe_url: Option<String>,
    scope: &'static str,
    frequency: &'static str,
    completed: bool,
    completed_date: String,
}

pub async fn checklist_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<ChecklistQuery>,
) -> Response {
    let Some(session) = require_session(&state, &headers).await else {
        return Redirect::to("/unlock").into_response();
    };

    let (profiles, selected_id, completions) = {
        let guard = state.vault.lock().await;
        let Some(vault) = guard.as_ref() else {
            return Redirect::to("/unlock").into_response();
        };
        let profiles = vault.list_profiles().unwrap_or_default();
        let selected_id = query
            .profile_id
            .filter(|id| profiles.iter().any(|p| p.id == *id))
            .or_else(|| profiles.first().map(|p| p.id));
        let completions = match selected_id {
            Some(pid) => vault.list_checklist_completions(pid).unwrap_or_default(),
            None => Default::default(),
        };
        (profiles, selected_id, completions)
    };

    let items: Vec<ChecklistItemView> = federal_opt_out_checklist()
        .into_iter()
        .map(|item| {
            let done_at = completions.get(item.id);
            ChecklistItemView {
                id: item.id,
                name: item.name,
                safe_url: safe_http_url(item.url).map(str::to_string),
                scope: item.scope,
                frequency: item.frequency,
                completed: done_at.is_some(),
                completed_date: done_at
                    .map(|d| d.format("%Y-%m-%d").to_string())
                    .unwrap_or_default(),
            }
        })
        .collect();

    let profile_options: Vec<ProfileOption> = profiles
        .iter()
        .map(|p| ProfileOption {
            id: p.id.to_string(),
            full_name: p.full_name.clone(),
        })
        .collect();

    render_html(
        &state,
        "checklist.html",
        context! {
            show_nav => true,
            active_nav => "checklist",
            csrf_token => session.csrf_token,
            notice => query.notice,
            error => query.error,
            profiles => profile_options,
            selected_profile_id => selected_id.map(|id| id.to_string()).unwrap_or_default(),
            items => items,
        },
    )
}

#[derive(Deserialize)]
pub struct ChecklistToggleForm {
    csrf_token: String,
    profile_id: Uuid,
    item_id: String,
    completed: String,
}

pub async fn checklist_toggle_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<ChecklistToggleForm>,
) -> Response {
    let Some(session) = require_session(&state, &headers).await else {
        return Redirect::to("/unlock").into_response();
    };
    if !verify_csrf(&session, &form.csrf_token) {
        return (StatusCode::FORBIDDEN, "Invalid CSRF token").into_response();
    }

    let valid_item = federal_opt_out_checklist()
        .iter()
        .any(|i| i.id == form.item_id);
    if !valid_item {
        return redirect_with_flash("/checklist", None, Some("Unknown checklist item."));
    }

    let completed = form.completed.eq_ignore_ascii_case("true");
    let result = {
        let guard = state.vault.lock().await;
        let Some(vault) = guard.as_ref() else {
            return Redirect::to("/unlock").into_response();
        };
        vault.set_checklist_item(form.profile_id, &form.item_id, completed, None)
    };

    let target = format!("/checklist?profile_id={}", form.profile_id);
    match result {
        Ok(()) => redirect_with_flash(
            &target,
            Some(if completed {
                "Checklist item marked completed."
            } else {
                "Checklist item marked pending."
            }),
            None,
        ),
        Err(err) => redirect_with_flash(&target, None, Some(&format!("Update failed: {err}"))),
    }
}

#[derive(Serialize)]
struct SentMessageView {
    id: String,
    sent_at: String,
    broker_id: String,
    recipient_email: String,
    template_key: String,
    disclosure_stage: String,
    subject: String,
}

#[derive(Serialize)]
struct AuditEventView {
    created_at: String,
    event_type: String,
    entity_id: String,
    detail: String,
}

pub async fn audit_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some(session) = require_session(&state, &headers).await else {
        return Redirect::to("/unlock").into_response();
    };

    let (messages, events) = {
        let guard = state.vault.lock().await;
        let Some(vault) = guard.as_ref() else {
            return Redirect::to("/unlock").into_response();
        };
        let messages = vault.list_sent_messages(None).unwrap_or_default();
        let events = vault.recent_audit_events(100).unwrap_or_default();
        (messages, events)
    };

    let msg_views: Vec<SentMessageView> = messages
        .into_iter()
        .map(|m| SentMessageView {
            id: m.id.to_string(),
            sent_at: m.sent_at.format("%Y-%m-%d %H:%M").to_string(),
            broker_id: m.broker_id,
            recipient_email: m.recipient_email,
            template_key: m.template_key,
            disclosure_stage: m.disclosure_stage,
            subject: m.subject,
        })
        .collect();

    let ev_views: Vec<AuditEventView> = events
        .into_iter()
        .map(|e| AuditEventView {
            created_at: e.created_at.format("%Y-%m-%d %H:%M:%S").to_string(),
            event_type: e.event_type,
            entity_id: e.entity_id.unwrap_or_else(|| "-".to_string()),
            detail: e.detail,
        })
        .collect();

    render_html(
        &state,
        "audit.html",
        context! {
            show_nav => true,
            active_nav => "audit",
            csrf_token => session.csrf_token,
            notice => Option::<String>::None,
            error => Option::<String>::None,
            messages => msg_views,
            events => ev_views,
        },
    )
}

#[derive(Deserialize)]
pub struct CreateProfileForm {
    csrf_token: String,
    full_name: String,
    email: String,
    phone: Option<String>,
    street: Option<String>,
    city: String,
    state: String,
    postal_code: String,
    jurisdiction: String,
    is_minor: Option<String>,
}

pub async fn profile_create_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<CreateProfileForm>,
) -> Response {
    let Some(session) = require_session(&state, &headers).await else {
        return Redirect::to("/unlock").into_response();
    };
    if !verify_csrf(&session, &form.csrf_token) {
        return (StatusCode::FORBIDDEN, "Invalid CSRF token").into_response();
    }

    let name = form.full_name.trim().to_string();
    let email = form.email.trim().to_string();
    if name.is_empty() || email.is_empty() {
        return redirect_with_flash("/", None, Some("Name and email are required."));
    }

    let now = Utc::now();
    let phones: Vec<String> = form
        .phone
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty())
        .into_iter()
        .collect();
    let street = form
        .street
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let is_minor = form
        .is_minor
        .as_deref()
        .map(|v| v == "true" || v == "on")
        .unwrap_or(false);

    let profile = Profile {
        id: Uuid::new_v4(),
        full_name: name.clone(),
        aliases: vec![],
        emails: vec![email],
        phones,
        addresses: vec![Address {
            street,
            city: form.city.trim().to_string(),
            state: form.state.trim().to_ascii_uppercase(),
            postal_code: form.postal_code.trim().to_string(),
            country: "US".into(),
            is_current: true,
        }],
        jurisdiction: Jurisdiction::from_code(&form.jurisdiction),
        is_minor,
        default_mailbox_id: None,
        created_at: now,
        updated_at: now,
    };

    let result = {
        let guard = state.vault.lock().await;
        let Some(vault) = guard.as_ref() else {
            return Redirect::to("/unlock").into_response();
        };
        vault.upsert_profile(&profile)
    };

    match result {
        Ok(()) => redirect_with_flash("/", Some(&format!("Added profile for {name}.")), None),
        Err(err) => redirect_with_flash("/", None, Some(&format!("Could not add profile: {err}"))),
    }
}

#[derive(Deserialize)]
pub struct AssignMailboxForm {
    csrf_token: String,
    profile_id: Uuid,
    mailbox_id: Uuid,
}

pub async fn profile_assign_mailbox_form_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<AssignMailboxForm>,
) -> Response {
    assign_mailbox_inner(state, headers, form.csrf_token, form.profile_id, form.mailbox_id).await
}

#[derive(Deserialize)]
pub struct AssignMailboxPathForm {
    csrf_token: String,
    mailbox_id: Uuid,
}

pub async fn profile_assign_mailbox_path_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(profile_id): Path<Uuid>,
    Form(form): Form<AssignMailboxPathForm>,
) -> Response {
    assign_mailbox_inner(state, headers, form.csrf_token, profile_id, form.mailbox_id).await
}

async fn assign_mailbox_inner(
    state: AppState,
    headers: HeaderMap,
    csrf_token: String,
    profile_id: Uuid,
    mailbox_id: Uuid,
) -> Response {
    let Some(session) = require_session(&state, &headers).await else {
        return Redirect::to("/unlock").into_response();
    };
    if !verify_csrf(&session, &csrf_token) {
        return (StatusCode::FORBIDDEN, "Invalid CSRF token").into_response();
    }

    let result = {
        let guard = state.vault.lock().await;
        let Some(vault) = guard.as_ref() else {
            return Redirect::to("/unlock").into_response();
        };
        vault.assign_profile_mailbox(profile_id, mailbox_id)
    };

    match result {
        Ok(p) => redirect_with_flash(
            "/",
            Some(&format!("Assigned default Gmail mailbox to {}.", p.full_name)),
            None,
        ),
        Err(err) => redirect_with_flash("/", None, Some(&format!("Assignment failed: {err}"))),
    }
}

#[derive(Deserialize)]
pub struct CreateMailboxForm {
    csrf_token: String,
    label: String,
    email: String,
    app_password: String,
    daily_limit: Option<u16>,
}

pub async fn mailbox_create_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<CreateMailboxForm>,
) -> Response {
    let Some(session) = require_session(&state, &headers).await else {
        return Redirect::to("/unlock").into_response();
    };
    if !verify_csrf(&session, &form.csrf_token) {
        return (StatusCode::FORBIDDEN, "Invalid CSRF token").into_response();
    }

    let email = form.email.trim().to_string();
    let secret = Zeroizing::new(form.app_password.trim().to_string());
    if email.is_empty() || secret.is_empty() {
        return redirect_with_flash("/", None, Some("Gmail address and App Password are required."));
    }

    let label = if form.label.trim().is_empty() {
        "Family Gmail".to_string()
    } else {
        form.label.trim().to_string()
    };
    let mailbox = MailboxConfig::gmail_app_password(
        label.clone(),
        email,
        secret.as_str().to_string(),
        form.daily_limit.unwrap_or(20),
    );

    let result = {
        let guard = state.vault.lock().await;
        let Some(vault) = guard.as_ref() else {
            return Redirect::to("/unlock").into_response();
        };
        vault.upsert_mailbox(&mailbox)
    };

    match result {
        Ok(()) => redirect_with_flash(
            "/",
            Some(&format!("Saved encrypted mailbox `{label}`.")),
            None,
        ),
        Err(err) => redirect_with_flash("/", None, Some(&format!("Could not save mailbox: {err}"))),
    }
}

pub async fn import_starter_brokers_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    let Some(session) = require_session(&state, &headers).await else {
        return Redirect::to("/unlock").into_response();
    };
    if !verify_csrf(&session, &form.csrf_token) {
        return (StatusCode::FORBIDDEN, "Invalid CSRF token").into_response();
    }

    let Some(dir) = state.config.starter_brokers_dir.as_ref() else {
        return redirect_with_flash("/", None, Some("No starter brokers directory configured."));
    };

    let brokers = match load_brokers_from_dir(dir) {
        Ok(list) => list,
        Err(err) => {
            return redirect_with_flash(
                "/",
                None,
                Some(&format!("Failed loading starter brokers: {err}")),
            );
        }
    };

    let result = {
        let mut guard = state.vault.lock().await;
        let Some(vault) = guard.as_mut() else {
            return Redirect::to("/unlock").into_response();
        };
        vault.upsert_brokers(&brokers)
    };

    match result {
        Ok(count) => redirect_with_flash(
            "/",
            Some(&format!("Imported {count} starter broker definition(s).")),
            None,
        ),
        Err(err) => redirect_with_flash("/", None, Some(&format!("Import failed: {err}"))),
    }
}

#[derive(Deserialize)]
pub struct DispatchActionForm {
    csrf_token: String,
    profile_id: Uuid,
    limit: Option<usize>,
    include_followups: Option<String>,
}

#[derive(Serialize)]
struct DispatchPreviewItemView {
    kind: &'static str,
    reference_code: String,
    broker_id: String,
    recipient_email: String,
    reply_to: String,
    subject: String,
    template_key: String,
    disclosed_fields: String,
    body_text: String,
}

pub async fn dispatch_dry_run_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<DispatchActionForm>,
) -> Response {
    let Some(session) = require_session(&state, &headers).await else {
        return Redirect::to("/unlock").into_response();
    };
    if !verify_csrf(&session, &form.csrf_token) {
        return (StatusCode::FORBIDDEN, "Invalid CSRF token").into_response();
    }

    let limit = form.limit.unwrap_or(10).clamp(1, 20);
    let include_overdue_followups = matches!(
        form.include_followups.as_deref(),
        Some("true" | "on" | "1")
    );
    let engine = DispatchEngine::dry_run();
    let opts = DispatchOptions {
        dry_run: true,
        max_batch: limit,
        include_overdue_followups,
        ..Default::default()
    };

    let report = {
        let mut guard = state.vault.lock().await;
        let Some(vault) = guard.as_mut() else {
            return Redirect::to("/unlock").into_response();
        };
        match engine
            .dispatch_queued_for_profile(vault, form.profile_id, None, &opts)
            .await
        {
            Ok(r) => r,
            Err(err) => {
                return redirect_with_flash("/", None, Some(&format!("Dry-run failed: {err}")));
            }
        }
    };

    let items: Vec<DispatchPreviewItemView> = report
        .items
        .iter()
        .map(|it| match it {
            DispatchItemOutcome::DryRunPreview {
                reference_code,
                broker_id,
                recipient_email,
                reply_to,
                subject,
                template_key,
                disclosed_fields,
                body_text,
                ..
            } => DispatchPreviewItemView {
                kind: "preview",
                reference_code: reference_code.clone(),
                broker_id: broker_id.clone(),
                recipient_email: recipient_email.clone(),
                reply_to: reply_to.clone(),
                subject: subject.clone(),
                template_key: template_key.clone(),
                disclosed_fields: disclosed_fields.join(", "),
                body_text: body_text.clone(),
            },
            DispatchItemOutcome::SkippedWebFormOnly {
                reference_code,
                broker_id,
                ..
            } => DispatchPreviewItemView {
                kind: "web_only",
                reference_code: reference_code.clone(),
                broker_id: broker_id.clone(),
                recipient_email: String::new(),
                reply_to: String::new(),
                subject: String::new(),
                template_key: String::new(),
                disclosed_fields: String::new(),
                body_text: String::new(),
            },
            DispatchItemOutcome::SkippedDailyCapReached {
                reference_code,
                broker_id,
            }
            | DispatchItemOutcome::Sent {
                reference_code,
                broker_id,
                ..
            }
            | DispatchItemOutcome::Failed {
                reference_code,
                broker_id,
                ..
            } => DispatchPreviewItemView {
                kind: "cap_hit",
                reference_code: reference_code.clone(),
                broker_id: broker_id.clone(),
                recipient_email: String::new(),
                reply_to: String::new(),
                subject: String::new(),
                template_key: String::new(),
                disclosed_fields: String::new(),
                body_text: String::new(),
            },
        })
        .collect();

    render_html(
        &state,
        "dispatch_preview.html",
        context! {
            show_nav => true,
            active_nav => "dashboard",
            csrf_token => session.csrf_token,
            notice => Option::<String>::None,
            error => Option::<String>::None,
            mailbox_email => report.mailbox_email,
            daily_limit => report.daily_limit,
            sent_before => report.sent_in_last_24h_before,
            preview_count => report.preview_count(),
            web_only_count => report.skipped_web_only_count(),
            cap_deferred_count => report.skipped_cap_count(),
            verify_send_ref => Option::<String>::None,
            items => items,
        },
    )
}

pub async fn dispatch_live_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<DispatchActionForm>,
) -> Response {
    let Some(session) = require_session(&state, &headers).await else {
        return Redirect::to("/unlock").into_response();
    };
    if !verify_csrf(&session, &form.csrf_token) {
        return (StatusCode::FORBIDDEN, "Invalid CSRF token").into_response();
    }

    let limit = form.limit.unwrap_or(5).clamp(1, 20);
    let include_overdue_followups = matches!(
        form.include_followups.as_deref(),
        Some("true" | "on" | "1")
    );
    let engine = DispatchEngine::live_gmail();
    let opts = DispatchOptions {
        dry_run: false,
        max_batch: limit,
        include_overdue_followups,
        ..Default::default()
    };

    let result = {
        let mut guard = state.vault.lock().await;
        let Some(vault) = guard.as_mut() else {
            return Redirect::to("/unlock").into_response();
        };
        engine
            .dispatch_queued_for_profile(vault, form.profile_id, None, &opts)
            .await
    };

    match result {
        Ok(report) => redirect_with_flash(
            "/",
            Some(&format!(
                "Live dispatch complete: sent={}, web_form_only={}, daily_cap_deferred={}.",
                report.sent_count(),
                report.skipped_web_only_count(),
                report.skipped_cap_count()
            )),
            None,
        ),
        Err(err) => redirect_with_flash("/", None, Some(&format!("Live dispatch failed: {err}"))),
    }
}

pub async fn poll_gmail_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    let Some(session) = require_session(&state, &headers).await else {
        return Redirect::to("/unlock").into_response();
    };
    if !verify_csrf(&session, &form.csrf_token) {
        return (StatusCode::FORBIDDEN, "Invalid CSRF token").into_response();
    }

    let llm_fallback: Option<Arc<dyn ReplyClassifier>> = match &state.config.llm_config {
        Some(cfg) => match OpenAiCompatibleClassifier::new(cfg.clone()) {
            Ok(clf) => Some(Arc::new(clf)),
            Err(err) => {
                tracing::warn!(error = %err, "failed to initialize LLM fallback; using rules only");
                None
            }
        },
        None => None,
    };

    let engine = ReplySyncEngine::gmail(llm_fallback);
    let opts = PollOptions::default();

    let (total_fetched, total_matched, total_transitioned) = {
        let mut guard = state.vault.lock().await;
        let Some(vault) = guard.as_mut() else {
            return Redirect::to("/unlock").into_response();
        };
        let ids: Vec<Uuid> = vault
            .list_mailboxes()
            .unwrap_or_default()
            .into_iter()
            .map(|m| m.id)
            .collect();
        if ids.is_empty() {
            return redirect_with_flash(
                "/inbox",
                None,
                Some("No Gmail mailboxes configured yet."),
            );
        }

        let mut fetched = 0usize;
        let mut matched = 0usize;
        let mut transitioned = 0usize;
        for mid in ids {
            match engine.poll_mailbox(vault, mid, &opts).await {
                Ok(report) => {
                    fetched += report.fetched_count;
                    matched += report.matched_count();
                    transitioned += report.transitioned_count();
                }
                Err(err) => {
                    return redirect_with_flash(
                        "/inbox",
                        None,
                        Some(&format!("IMAP poll failed: {err}")),
                    );
                }
            }
        }
        (fetched, matched, transitioned)
    };

    redirect_with_flash(
        "/inbox",
        Some(&format!(
            "IMAP poll complete: fetched={total_fetched}, matched={total_matched}, transitioned={total_transitioned}."
        )),
        None,
    )
}

pub async fn maintain_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    let Some(session) = require_session(&state, &headers).await else {
        return Redirect::to("/unlock").into_response();
    };
    if !verify_csrf(&session, &form.csrf_token) {
        return (StatusCode::FORBIDDEN, "Invalid CSRF token").into_response();
    }

    let result = {
        let mut guard = state.vault.lock().await;
        let Some(vault) = guard.as_mut() else {
            return Redirect::to("/unlock").into_response();
        };
        vault.run_lifecycle_maintenance(Utc::now(), &MaintenancePolicy::default())
    };

    match result {
        Ok(report) => redirect_with_flash(
            "/",
            Some(&format!(
                "Maintenance complete: overdue={}, non_compliant={}, recheck_due={}, requeued={}, due_followups={}, due_queued={}.",
                report.marked_overdue.len(),
                report.marked_non_compliant.len(),
                report.marked_recheck_due.len(),
                report.requeued_from_recheck.len(),
                report.due_followups,
                report.due_queued
            )),
            None,
        ),
        Err(err) => redirect_with_flash("/", None, Some(&format!("Maintenance failed: {err}"))),
    }
}

pub async fn import_ca_csv_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    mut multipart: Multipart,
) -> Response {
    let Some(session) = require_session(&state, &headers).await else {
        return Redirect::to("/unlock").into_response();
    };

    let mut csrf_token = String::new();
    let mut csv_bytes: Option<Vec<u8>> = None;

    while let Ok(Some(field)) = multipart.next_field().await {
        match field.name() {
            Some("csrf_token") => {
                if let Ok(text) = field.text().await {
                    csrf_token = text;
                }
            }
            Some("csv_file") => match field.bytes().await {
                Ok(data) if data.len() <= 2 * 1024 * 1024 => {
                    csv_bytes = Some(data.to_vec());
                }
                Ok(_) => {
                    return redirect_with_flash(
                        "/",
                        None,
                        Some("CSV upload exceeds 2 MiB limit."),
                    );
                }
                Err(err) => {
                    return redirect_with_flash(
                        "/",
                        None,
                        Some(&format!("Failed reading uploaded CSV: {err}")),
                    );
                }
            },
            _ => {}
        }
    }

    if !verify_csrf(&session, &csrf_token) {
        return (StatusCode::FORBIDDEN, "Invalid CSRF token").into_response();
    }

    let Some(bytes) = csv_bytes.filter(|b| !b.is_empty()) else {
        return redirect_with_flash("/", None, Some("Please select a non-empty CSV file."));
    };
    let csv_text = match String::from_utf8(bytes) {
        Ok(s) => s,
        Err(_) => {
            return redirect_with_flash("/", None, Some("Uploaded CSV file must be valid UTF-8."));
        }
    };

    let brokers = match import_ca_cppa_csv_str(&csv_text) {
        Ok(list) => list,
        Err(err) => {
            return redirect_with_flash("/", None, Some(&format!("Invalid CA CPPA CSV: {err}")));
        }
    };
    if brokers.is_empty() {
        return redirect_with_flash(
            "/",
            None,
            Some("No valid broker entries found in the uploaded CSV."),
        );
    }

    let result = {
        let mut guard = state.vault.lock().await;
        let Some(vault) = guard.as_mut() else {
            return Redirect::to("/unlock").into_response();
        };
        vault.upsert_brokers(&brokers)
    };

    match result {
        Ok(count) => redirect_with_flash(
            "/",
            Some(&format!("Imported {count} broker(s) from CA CPPA CSV.")),
            None,
        ),
        Err(err) => redirect_with_flash("/", None, Some(&format!("CSV import failed: {err}"))),
    }
}

fn parse_list_field(raw: &str) -> Vec<String> {
    raw.split([',', '\n', '\r'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

pub async fn profile_edit_get(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(profile_id): Path<Uuid>,
    Query(query): Query<FlashQuery>,
) -> Response {
    let Some(session) = require_session(&state, &headers).await else {
        return Redirect::to("/unlock").into_response();
    };

    let (profile, mailboxes) = {
        let guard = state.vault.lock().await;
        let Some(vault) = guard.as_ref() else {
            return Redirect::to("/unlock").into_response();
        };
        let Some(profile) = vault.get_profile(profile_id).ok().flatten() else {
            return redirect_with_flash("/", None, Some("Profile not found."));
        };
        let mailboxes = vault.list_mailboxes().unwrap_or_default();
        (profile, mailboxes)
    };

    let current_addr = profile
        .addresses
        .iter()
        .find(|a| a.is_current)
        .or_else(|| profile.addresses.first());
    let prev_addrs_text = profile
        .addresses
        .iter()
        .filter(|a| !a.is_current)
        .map(|a| {
            format!(
                "{} | {} | {} | {}",
                a.street.as_deref().unwrap_or(""),
                a.city,
                a.state,
                a.postal_code
            )
        })
        .collect::<Vec<_>>()
        .join("\n");

    #[derive(Serialize)]
    struct MailboxOption {
        id: String,
        label: String,
    }
    let mb_options: Vec<MailboxOption> = mailboxes
        .into_iter()
        .map(|m| MailboxOption {
            id: m.id.to_string(),
            label: m.label.clone(),
        })
        .collect();

    render_html(
        &state,
        "profile_edit.html",
        context! {
            show_nav => true,
            active_nav => "dashboard",
            csrf_token => session.csrf_token,
            notice => query.notice,
            error => query.error,
            profile_id => profile.id.to_string(),
            full_name => profile.full_name,
            emails_text => profile.emails.join("\n"),
            phones_text => profile.phones.join("\n"),
            aliases_text => profile.aliases.join("\n"),
            street => current_addr.and_then(|a| a.street.clone()).unwrap_or_default(),
            city => current_addr.map(|a| a.city.clone()).unwrap_or_default(),
            state => current_addr.map(|a| a.state.clone()).unwrap_or_default(),
            postal_code => current_addr.map(|a| a.postal_code.clone()).unwrap_or_default(),
            previous_addresses => prev_addrs_text,
            jurisdiction => profile.jurisdiction.to_string(),
            is_minor => profile.is_minor,
            default_mailbox_id => profile.default_mailbox_id.map(|u| u.to_string()).unwrap_or_default(),
            mailboxes => mb_options,
        },
    )
}

#[derive(Deserialize)]
pub struct UpdateProfileForm {
    csrf_token: String,
    full_name: String,
    emails: String,
    phones: Option<String>,
    aliases: Option<String>,
    street: Option<String>,
    city: String,
    state: String,
    postal_code: String,
    previous_addresses: Option<String>,
    jurisdiction: String,
    is_minor: Option<String>,
    default_mailbox_id: Option<String>,
}

pub async fn profile_update_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(profile_id): Path<Uuid>,
    Form(form): Form<UpdateProfileForm>,
) -> Response {
    let Some(session) = require_session(&state, &headers).await else {
        return Redirect::to("/unlock").into_response();
    };
    if !verify_csrf(&session, &form.csrf_token) {
        return (StatusCode::FORBIDDEN, "Invalid CSRF token").into_response();
    }

    let name = form.full_name.trim().to_string();
    let emails = parse_list_field(&form.emails);
    if name.is_empty() || emails.is_empty() {
        return redirect_with_flash(
            &format!("/profiles/{profile_id}/edit"),
            None,
            Some("Full name and at least one email are required."),
        );
    }

    let mut addresses = vec![Address {
        street: form
            .street
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        city: form.city.trim().to_string(),
        state: form.state.trim().to_ascii_uppercase(),
        postal_code: form.postal_code.trim().to_string(),
        country: "US".into(),
        is_current: true,
    }];

    if let Some(prev_raw) = form.previous_addresses {
        for line in prev_raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let parts: Vec<&str> = trimmed.split('|').map(str::trim).collect();
            if parts.len() >= 4 {
                addresses.push(Address {
                    street: if parts[0].is_empty() {
                        None
                    } else {
                        Some(parts[0].to_string())
                    },
                    city: parts[1].to_string(),
                    state: parts[2].to_ascii_uppercase(),
                    postal_code: parts[3].to_string(),
                    country: "US".into(),
                    is_current: false,
                });
            }
        }
    }

    let default_mailbox_id = form
        .default_mailbox_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| Uuid::parse_str(s).ok());
    let is_minor = matches!(form.is_minor.as_deref(), Some("true" | "on" | "1"));

    let result = {
        let guard = state.vault.lock().await;
        let Some(vault) = guard.as_ref() else {
            return Redirect::to("/unlock").into_response();
        };
        let Some(mut profile) = vault.get_profile(profile_id).ok().flatten() else {
            return redirect_with_flash("/", None, Some("Profile not found."));
        };
        profile.full_name = name.clone();
        profile.emails = emails;
        profile.phones = form
            .phones
            .as_deref()
            .map(parse_list_field)
            .unwrap_or_default();
        profile.aliases = form
            .aliases
            .as_deref()
            .map(parse_list_field)
            .unwrap_or_default();
        profile.addresses = addresses;
        profile.jurisdiction = Jurisdiction::from_code(&form.jurisdiction);
        profile.is_minor = is_minor;
        profile.default_mailbox_id = default_mailbox_id;
        profile.updated_at = Utc::now();
        vault.upsert_profile(&profile)
    };

    match result {
        Ok(()) => redirect_with_flash("/", Some(&format!("Updated profile for {name}.")), None),
        Err(err) => redirect_with_flash(
            &format!("/profiles/{profile_id}/edit"),
            None,
            Some(&format!("Update failed: {err}")),
        ),
    }
}

pub async fn profile_delete_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(profile_id): Path<Uuid>,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    let Some(session) = require_session(&state, &headers).await else {
        return Redirect::to("/unlock").into_response();
    };
    if !verify_csrf(&session, &form.csrf_token) {
        return (StatusCode::FORBIDDEN, "Invalid CSRF token").into_response();
    }

    let result = {
        let guard = state.vault.lock().await;
        let Some(vault) = guard.as_ref() else {
            return Redirect::to("/unlock").into_response();
        };
        vault.delete_profile(profile_id)
    };

    match result {
        Ok(true) => redirect_with_flash("/", Some("Profile deleted."), None),
        Ok(false) => redirect_with_flash("/", None, Some("Profile not found.")),
        Err(err) => redirect_with_flash("/", None, Some(&format!("Delete failed: {err}"))),
    }
}

pub async fn mailbox_edit_get(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(mailbox_id): Path<Uuid>,
    Query(query): Query<FlashQuery>,
) -> Response {
    let Some(session) = require_session(&state, &headers).await else {
        return Redirect::to("/unlock").into_response();
    };

    let mailbox = {
        let guard = state.vault.lock().await;
        let Some(vault) = guard.as_ref() else {
            return Redirect::to("/unlock").into_response();
        };
        let Some(mb) = vault.get_mailbox(mailbox_id).ok().flatten() else {
            return redirect_with_flash("/", None, Some("Mailbox not found."));
        };
        mb
    };

    render_html(
        &state,
        "mailbox_edit.html",
        context! {
            show_nav => true,
            active_nav => "dashboard",
            csrf_token => session.csrf_token,
            notice => query.notice,
            error => query.error,
            mailbox_id => mailbox.id.to_string(),
            label => mailbox.label,
            email_address => mailbox.email_address,
            daily_send_limit => mailbox.daily_send_limit,
            use_plus_addressing => mailbox.use_plus_addressing,
        },
    )
}

#[derive(Deserialize)]
pub struct UpdateMailboxForm {
    csrf_token: String,
    label: String,
    email: String,
    daily_limit: Option<u16>,
    use_plus_addressing: Option<String>,
    app_password: Option<String>,
}

pub async fn mailbox_update_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(mailbox_id): Path<Uuid>,
    Form(form): Form<UpdateMailboxForm>,
) -> Response {
    let Some(session) = require_session(&state, &headers).await else {
        return Redirect::to("/unlock").into_response();
    };
    if !verify_csrf(&session, &form.csrf_token) {
        return (StatusCode::FORBIDDEN, "Invalid CSRF token").into_response();
    }

    let label = form.label.trim().to_string();
    let email = form.email.trim().to_string();
    if label.is_empty() || email.is_empty() {
        return redirect_with_flash(
            &format!("/mailboxes/{mailbox_id}/edit"),
            None,
            Some("Label and email address are required."),
        );
    }

    let new_secret = form
        .app_password
        .map(|s| Zeroizing::new(s.trim().to_string()))
        .filter(|s| !s.is_empty());

    let result = {
        let guard = state.vault.lock().await;
        let Some(vault) = guard.as_ref() else {
            return Redirect::to("/unlock").into_response();
        };
        let Some(mut mb) = vault.get_mailbox(mailbox_id).ok().flatten() else {
            return redirect_with_flash("/", None, Some("Mailbox not found."));
        };
        mb.label = label.clone();
        mb.email_address = email;
        mb.daily_send_limit = form.daily_limit.unwrap_or(mb.daily_send_limit).clamp(1, 100);
        mb.use_plus_addressing = matches!(
            form.use_plus_addressing.as_deref(),
            Some("true" | "on" | "1")
        );
        if let Some(secret) = new_secret {
            mb.auth = AuthMechanism::AppPassword {
                secret: secret.as_str().to_string(),
            };
        }
        vault.upsert_mailbox(&mb)
    };

    match result {
        Ok(()) => redirect_with_flash("/", Some(&format!("Updated mailbox `{label}`.")), None),
        Err(err) => redirect_with_flash(
            &format!("/mailboxes/{mailbox_id}/edit"),
            None,
            Some(&format!("Update failed: {err}")),
        ),
    }
}

pub async fn mailbox_delete_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(mailbox_id): Path<Uuid>,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    let Some(session) = require_session(&state, &headers).await else {
        return Redirect::to("/unlock").into_response();
    };
    if !verify_csrf(&session, &form.csrf_token) {
        return (StatusCode::FORBIDDEN, "Invalid CSRF token").into_response();
    }

    let result = {
        let mut guard = state.vault.lock().await;
        let Some(vault) = guard.as_mut() else {
            return Redirect::to("/unlock").into_response();
        };
        vault.delete_mailbox(mailbox_id)
    };

    match result {
        Ok(true) => redirect_with_flash("/", Some("Mailbox deleted."), None),
        Ok(false) => redirect_with_flash("/", None, Some("Mailbox not found.")),
        Err(err) => redirect_with_flash("/", None, Some(&format!("Delete failed: {err}"))),
    }
}

pub async fn request_verify_preview_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(reference_code): Path<String>,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    let Some(session) = require_session(&state, &headers).await else {
        return Redirect::to("/unlock").into_response();
    };
    if !verify_csrf(&session, &form.csrf_token) {
        return (StatusCode::FORBIDDEN, "Invalid CSRF token").into_response();
    }

    let engine = DispatchEngine::dry_run();
    let (outcome, mailbox_email, daily_limit, sent_before) = {
        let mut guard = state.vault.lock().await;
        let Some(vault) = guard.as_mut() else {
            return Redirect::to("/unlock").into_response();
        };
        let req_opt = vault.find_request_by_reference(&reference_code).ok().flatten();
        let (mb_email, cap, sent_b) = req_opt
            .and_then(|req| vault.get_profile(req.profile_id).ok().flatten())
            .and_then(|prof| {
                prof.default_mailbox_id
                    .and_then(|mid| vault.get_mailbox(mid).ok().flatten())
                    .or_else(|| vault.list_mailboxes().ok().and_then(|v| (v.len() == 1).then(|| v[0].clone())))
            })
            .map(|mb| {
                let s = vault
                    .count_sent_last_24h_for_mailbox(mb.id, Utc::now())
                    .unwrap_or(0);
                (mb.email_address.clone(), mb.daily_send_limit, s)
            })
            .unwrap_or_else(|| ("(unassigned)".into(), 0, 0));

        match engine
            .dispatch_single_request(
                vault,
                &reference_code,
                None,
                DisclosureStage::Verification,
                true,
            )
            .await
        {
            Ok(out) => (out, mb_email, cap, sent_b),
            Err(err) => {
                return redirect_with_flash(
                    "/requests",
                    None,
                    Some(&format!("Verification preview failed: {err}")),
                );
            }
        }
    };

    let (item_view, preview_count, web_only_count, cap_deferred_count, can_send) = match outcome {
        DispatchItemOutcome::DryRunPreview {
            reference_code,
            broker_id,
            recipient_email,
            reply_to,
            subject,
            template_key,
            disclosed_fields,
            body_text,
            ..
        } => (
            DispatchPreviewItemView {
                kind: "preview",
                reference_code,
                broker_id,
                recipient_email,
                reply_to,
                subject,
                template_key,
                disclosed_fields: disclosed_fields.join(", "),
                body_text,
            },
            1usize,
            0usize,
            0usize,
            true,
        ),
        DispatchItemOutcome::SkippedWebFormOnly {
            reference_code,
            broker_id,
            ..
        } => (
            DispatchPreviewItemView {
                kind: "web_only",
                reference_code,
                broker_id,
                recipient_email: String::new(),
                reply_to: String::new(),
                subject: String::new(),
                template_key: String::new(),
                disclosed_fields: String::new(),
                body_text: String::new(),
            },
            0,
            1,
            0,
            false,
        ),
        DispatchItemOutcome::SkippedDailyCapReached {
            reference_code,
            broker_id,
        }
        | DispatchItemOutcome::Sent {
            reference_code,
            broker_id,
            ..
        }
        | DispatchItemOutcome::Failed {
            reference_code,
            broker_id,
            ..
        } => (
            DispatchPreviewItemView {
                kind: "cap_hit",
                reference_code,
                broker_id,
                recipient_email: String::new(),
                reply_to: String::new(),
                subject: String::new(),
                template_key: String::new(),
                disclosed_fields: String::new(),
                body_text: String::new(),
            },
            0,
            0,
            1,
            false,
        ),
    };

    render_html(
        &state,
        "dispatch_preview.html",
        context! {
            show_nav => true,
            active_nav => "requests",
            csrf_token => session.csrf_token,
            notice => Option::<String>::None,
            error => Option::<String>::None,
            mailbox_email => mailbox_email,
            daily_limit => daily_limit,
            sent_before => sent_before,
            preview_count => preview_count,
            web_only_count => web_only_count,
            cap_deferred_count => cap_deferred_count,
            verify_send_ref => if can_send { Some(reference_code) } else { None },
            items => vec![item_view],
        },
    )
}

pub async fn request_verify_send_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(reference_code): Path<String>,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    let Some(session) = require_session(&state, &headers).await else {
        return Redirect::to("/unlock").into_response();
    };
    if !verify_csrf(&session, &form.csrf_token) {
        return (StatusCode::FORBIDDEN, "Invalid CSRF token").into_response();
    }

    let engine = DispatchEngine::live_gmail();
    let result = {
        let mut guard = state.vault.lock().await;
        let Some(vault) = guard.as_mut() else {
            return Redirect::to("/unlock").into_response();
        };
        engine
            .dispatch_single_request(
                vault,
                &reference_code,
                None,
                DisclosureStage::Verification,
                false,
            )
            .await
    };

    match result {
        Ok(DispatchItemOutcome::Sent { .. }) => redirect_with_flash(
            "/requests",
            Some(&format!("Verification reply sent for {reference_code}.")),
            None,
        ),
        Ok(DispatchItemOutcome::SkippedDailyCapReached { .. }) => redirect_with_flash(
            "/requests",
            None,
            Some("Daily Gmail send cap reached; try again after 24h window resets."),
        ),
        Ok(DispatchItemOutcome::SkippedWebFormOnly { .. }) => redirect_with_flash(
            "/requests",
            None,
            Some("Broker only accepts web-form opt-outs."),
        ),
        Ok(DispatchItemOutcome::Failed { error, .. }) => redirect_with_flash(
            "/requests",
            None,
            Some(&format!("Verification reply failed: {error}")),
        ),
        Ok(DispatchItemOutcome::DryRunPreview { .. }) => {
            redirect_with_flash("/requests", Some("Preview generated."), None)
        }
        Err(err) => redirect_with_flash(
            "/requests",
            None,
            Some(&format!("Verification send failed: {err}")),
        ),
    }
}

pub async fn message_detail_get(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(message_id): Path<Uuid>,
) -> Response {
    let Some(session) = require_session(&state, &headers).await else {
        return Redirect::to("/unlock").into_response();
    };

    let msg = {
        let guard = state.vault.lock().await;
        let Some(vault) = guard.as_ref() else {
            return Redirect::to("/unlock").into_response();
        };
        vault.get_sent_message(message_id).ok().flatten()
    };

    let Some(m) = msg else {
        return (StatusCode::NOT_FOUND, "Archived message not found").into_response();
    };

    render_html(
        &state,
        "message_detail.html",
        context! {
            show_nav => true,
            active_nav => "audit",
            csrf_token => session.csrf_token,
            notice => Option::<String>::None,
            error => Option::<String>::None,
            broker_id => m.broker_id,
            recipient_email => m.recipient_email,
            subject => m.subject,
            template_key => m.template_key,
            disclosure_stage => m.disclosure_stage,
            message_id => m.message_id,
            sent_at => m.sent_at.format("%Y-%m-%d %H:%M UTC").to_string(),
            raw_eml => m.raw_eml,
        },
    )
}

