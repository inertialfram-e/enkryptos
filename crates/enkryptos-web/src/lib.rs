pub mod routes;
pub mod security;

use axum::{
    Router, middleware,
    routing::{get, post},
};
use chrono::{DateTime, Utc};
use enkryptos_llm::LlmConfig;
use enkryptos_vault::Vault;
use minijinja::{AutoEscape, Environment};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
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
    pub templates: Arc<Environment<'static>>,
}

impl AppState {
    pub fn new(config: WebConfig) -> Self {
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

        Self {
            config: Arc::new(config),
            vault: Arc::new(Mutex::new(None)),
            sessions: Arc::new(RwLock::new(HashMap::new())),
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
        .route("/checklist", get(routes::checklist_page))
        .route("/checklist/toggle", post(routes::checklist_toggle_post))
        .route("/audit", get(routes::audit_page))
        .route("/profiles", post(routes::profile_create_post))
        .route(
            "/profiles/assign-mailbox",
            post(routes::profile_assign_mailbox_form_post),
        )
        .route(
            "/profiles/{id}/mailbox",
            post(routes::profile_assign_mailbox_path_post),
        )
        .route("/mailboxes", post(routes::mailbox_create_post))
        .route(
            "/brokers/import-starter",
            post(routes::import_starter_brokers_post),
        )
        .route(
            "/actions/dispatch-dry-run",
            post(routes::dispatch_dry_run_post),
        )
        .route("/actions/dispatch-live", post(routes::dispatch_live_post))
        .route("/actions/poll", post(routes::poll_gmail_post))
        .layer(middleware::from_fn(security::security_headers_middleware))
        .layer(RequestBodyLimitLayer::new(256 * 1024))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

pub async fn serve(config: WebConfig) -> Result<(), WebError> {
    let bind_addr = config.bind_addr;
    let state = AppState::new(config);
    let app = build_router(state);

    let listener = tokio::net::TcpListener::bind(bind_addr)
        .await
        .map_err(|source| WebError::Bind {
            addr: bind_addr,
            source,
        })?;

    tracing::info!(%bind_addr, "Enkryptōs web dashboard listening");
    println!("Enkryptōs web dashboard listening on http://{bind_addr}");
    println!("Open http://{bind_addr}/unlock in your browser to unlock or initialize the vault.");

    axum::serve(listener, app).await?;
    Ok(())
}
