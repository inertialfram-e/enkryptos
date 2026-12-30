pub mod routes;
pub mod security;

use axum::{
    Router, middleware,
    routing::{get, post},
};
use chrono::{DateTime, Utc};
use enkryptos_core::ReplyClassifier;
use enkryptos_llm::{LlmConfig, OpenAiCompatibleClassifier};
use enkryptos_mail::{
    GmailImapSource, GmailSmtpTransport, SchedulerConfig, run_scheduler_tick,
};
use enkryptos_vault::Vault;
use minijinja::{AutoEscape, Environment};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::sync::{Mutex, RwLock};
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::trace::TraceLayer;

#[derive(Debug, Clone)]
pub struct WebConfig {
    pub vault_path: PathBuf,
    pub bind_addr: SocketAddr,
    pub starter_brokers_dir: Option<PathBuf>,
    pub session_timeout_secs: u64,
    pub secure_cookies: bool,
    pub llm_config: Option<LlmConfig>,
    pub scheduler: Option<SchedulerConfig>,
}

impl Default for WebConfig {
    fn default() -> Self {
        Self {
            vault_path: PathBuf::from("./vault/enkryptos.db"),
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 8080)),
            starter_brokers_dir: Some(PathBuf::from("./brokers/starter")),
            session_timeout_secs: 1800,
            secure_cookies: false,
            llm_config: None,
            scheduler: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Session {
    pub csrf_token: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<WebConfig>,
    pub vault: Arc<Mutex<Option<Vault>>>,
    pub sessions: Arc<RwLock<HashMap<String, Session>>>,
    pub unlock_throttle: Arc<Mutex<security::UnlockThrottle>>,
    pub templates: Arc<Environment<'static>>,
}

impl AppState {
    pub fn new(config: WebConfig) -> Self {
        Self::with_initial_vault(config, None)
    }

    pub fn with_initial_vault(config: WebConfig, initial_vault: Option<Vault>) -> Self {
        let mut env = Environment::new();
        env.set_auto_escape_callback(|name| {
            if name.ends_with(".html") {
                AutoEscape::Html
            } else {
                AutoEscape::None
            }
        });
        env.add_template("base.html", include_str!("../templates/base.html"))
            .expect("valid base.html");
        env.add_template("unlock.html", include_str!("../templates/unlock.html"))
            .expect("valid unlock.html");
        env.add_template("dashboard.html", include_str!("../templates/dashboard.html"))
            .expect("valid dashboard.html");
        env.add_template("queue.html", include_str!("../templates/queue.html"))
            .expect("valid queue.html");
        env.add_template("inbox.html", include_str!("../templates/inbox.html"))
            .expect("valid inbox.html");
        env.add_template("requests.html", include_str!("../templates/requests.html"))
            .expect("valid requests.html");
        env.add_template("checklist.html", include_str!("../templates/checklist.html"))
            .expect("valid checklist.html");
        env.add_template("audit.html", include_str!("../templates/audit.html"))
            .expect("valid audit.html");
        env.add_template(
            "dispatch_preview.html",
            include_str!("../templates/dispatch_preview.html"),
        )
        .expect("valid dispatch_preview.html");
        env.add_template(
            "profile_edit.html",
            include_str!("../templates/profile_edit.html"),
        )
        .expect("valid profile_edit.html");
        env.add_template(
            "mailbox_edit.html",
            include_str!("../templates/mailbox_edit.html"),
        )
        .expect("valid mailbox_edit.html");
        env.add_template(
            "message_detail.html",
            include_str!("../templates/message_detail.html"),
        )
        .expect("valid message_detail.html");

        Self {
            config: Arc::new(config),
            vault: Arc::new(Mutex::new(initial_vault)),
            sessions: Arc::new(RwLock::new(HashMap::new())),
            unlock_throttle: Arc::new(Mutex::new(security::UnlockThrottle::default())),
            templates: Arc::new(env),
        }
    }
}

#[derive(Debug, Error)]
pub enum WebError {
    #[error("failed to bind {addr}: {source}")]
    Bind {
        addr: SocketAddr,
        #[source]
        source: std::io::Error,
    },
    #[error("HTTP server error: {0}")]
    Serve(#[from] std::io::Error),
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(routes::health))
        .route("/assets/app.css", get(routes::asset_css))
        .route("/assets/app.js", get(routes::asset_js))
        .route("/unlock", get(routes::unlock_get).post(routes::unlock_post))
        .route("/lock", post(routes::lock_post))
        .route("/", get(routes::dashboard))
        .route("/queue", get(routes::queue_page))
        .route(
            "/queue/{reference_code}/submitted",
            post(routes::queue_mark_submitted),
        )
        .route("/inbox", get(routes::inbox_page))
        .route("/requests", get(routes::requests_page))
        .route("/requests/queue", post(routes::requests_queue_post))
        .route(
            "/requests/{reference_code}/transition",
            post(routes::request_transition_post),
        )
        .route(
            "/requests/{reference_code}/verify-preview",
            post(routes::request_verify_preview_post),
        )
        .route(
            "/requests/{reference_code}/verify-send",
            post(routes::request_verify_send_post),
        )
        .route("/checklist", get(routes::checklist_page))
        .route("/checklist/toggle", post(routes::checklist_toggle_post))
        .route("/audit", get(routes::audit_page))
        .route("/messages/{id}", get(routes::message_detail_get))
        .route("/profiles", post(routes::profile_create_post))
        .route("/profiles/{id}/edit", get(routes::profile_edit_get))
        .route("/profiles/{id}", post(routes::profile_update_post))
        .route("/profiles/{id}/delete", post(routes::profile_delete_post))
        .route(
            "/profiles/assign-mailbox",
            post(routes::profile_assign_mailbox_form_post),
        )
        .route(
            "/profiles/{id}/mailbox",
            post(routes::profile_assign_mailbox_path_post),
        )
        .route("/mailboxes", post(routes::mailbox_create_post))
        .route("/mailboxes/{id}/edit", get(routes::mailbox_edit_get))
        .route("/mailboxes/{id}", post(routes::mailbox_update_post))
        .route("/mailboxes/{id}/delete", post(routes::mailbox_delete_post))
        .route(
            "/brokers/import-starter",
            post(routes::import_starter_brokers_post),
        )
        .route(
            "/brokers/import-ca-csv",
            post(routes::import_ca_csv_post),
        )
        .route("/actions/maintain", post(routes::maintain_post))
        .route(
            "/actions/dispatch-dry-run",
            post(routes::dispatch_dry_run_post),
        )
        .route("/actions/dispatch-live", post(routes::dispatch_live_post))
        .route("/actions/poll", post(routes::poll_gmail_post))
        .layer(middleware::from_fn(security::security_headers_middleware))
        .layer(RequestBodyLimitLayer::new(2 * 1024 * 1024))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

pub async fn serve(config: WebConfig) -> Result<(), WebError> {
    serve_with_initial_vault(config, None).await
}

pub async fn serve_with_initial_vault(
    config: WebConfig,
    initial_vault: Option<Vault>,
) -> Result<(), WebError> {
    let bind_addr = config.bind_addr;
    let scheduler_cfg = config.scheduler.clone();
    let llm_cfg = config.llm_config.clone();
    let pre_unlocked = initial_vault.is_some();

    let state = AppState::with_initial_vault(config, initial_vault);
    let scheduler_handle = scheduler_cfg.map(|sched_cfg| {
        let vault_arc = state.vault.clone();
        let llm_fallback: Option<Arc<dyn ReplyClassifier>> = llm_cfg.and_then(|c| {
            OpenAiCompatibleClassifier::new(c)
                .ok()
                .map(|clf| Arc::new(clf) as Arc<dyn ReplyClassifier>)
        });
        let period = Duration::from_secs(sched_cfg.poll_interval_secs.max(60));
        tracing::info!(
            poll_interval_secs = period.as_secs(),
            auto_dispatch_live = sched_cfg.auto_dispatch_live,
            pre_unlocked,
            "starting background scheduler task"
        );
        tokio::spawn(async move {
            let mut ticker =
                tokio::time::interval_at(tokio::time::Instant::now() + Duration::from_secs(10), period);
            loop {
                ticker.tick().await;
                let mut guard = vault_arc.lock().await;
                let Some(ref mut vault) = *guard else {
                    tracing::debug!("scheduler tick skipped (vault locked)");
                    continue;
                };
                match run_scheduler_tick(
                    vault,
                    Arc::new(GmailImapSource),
                    Arc::new(GmailSmtpTransport),
                    llm_fallback.clone(),
                    &sched_cfg,
                    Utc::now(),
                )
                .await
                {
                    Ok(report) => {
                        tracing::info!(
                            overdue = report.maintenance.marked_overdue.len(),
                            non_compliant = report.maintenance.marked_non_compliant.len(),
                            recheck_due = report.maintenance.marked_recheck_due.len(),
                            requeued = report.maintenance.requeued_from_recheck.len(),
                            mailboxes_polled = report.poll_reports.len(),
                            poll_errors = report.poll_errors.len(),
                            profiles_dispatched = report.dispatch_reports.len(),
                            dispatch_errors = report.dispatch_errors.len(),
                            "scheduled maintenance tick completed"
                        );
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "scheduled maintenance tick failed");
                    }
                }
            }
        })
    });

    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind(bind_addr)
        .await
        .map_err(|source| WebError::Bind {
            addr: bind_addr,
            source,
        })?;

    tracing::info!(%bind_addr, pre_unlocked, "Enkryptōs web dashboard listening");
    println!("Enkryptōs web dashboard listening on http://{bind_addr}");
    println!("Open http://{bind_addr}/unlock in your browser to unlock or initialize the vault.");

    let serve_result = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await;

    if let Some(handle) = scheduler_handle {
        handle.abort();
    }

    serve_result?;
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    tracing::info!("shutdown signal received; stopping Enkryptōs gracefully");
}

