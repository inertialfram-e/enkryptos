use anyhow::{Context, Result, bail};
use chrono::Utc;
use clap::{Parser, Subcommand};
use enkryptos_core::{
    Address, AuthMechanism, IncomingReply, Jurisdiction, MailboxConfig, PiiRedactor, Profile,
    ReplyClassifier, RequestStatus, RuleBasedClassifier, Tier, federal_opt_out_checklist,
};
use enkryptos_llm::{LlmConfig, OpenAiCompatibleClassifier};
use enkryptos_mail::{
    DispatchEngine, DispatchItemOutcome, DispatchOptions, GmailImapSource, GmailSmtpTransport,
    PollOptions, ReplySyncEngine, SchedulerConfig, run_scheduler_tick,
};
use enkryptos_registry::{import_ca_cppa_csv, load_brokers_from_dir};
use enkryptos_templates::DisclosureStage;
use enkryptos_vault::{MaintenancePolicy, Vault};
use enkryptos_web::WebConfig;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "enkryptos",
    version,
    about = "Enkryptōs — Local-first, family-ready data-broker removal tool"
)]
struct Cli {
    /// Path to encrypted SQLCipher vault file.
    #[arg(long, global = true, default_value = "./vault/enkryptos.db")]
    vault: PathBuf,

    /// Optional env var holding the vault passphrase (for headless/CI/systemd-creds use).
    #[arg(long, global = true, env = "ENKRYPTOS_PASSPHRASE", hide_env_values = true)]
    passphrase: Option<String>,

    /// Optional file path containing the vault passphrase (e.g., systemd credential file).
    #[arg(long, global = true, env = "ENKRYPTOS_PASSPHRASE_FILE")]
    passphrase_file: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize or inspect the encrypted SQLCipher vault.
    Vault {
        #[command(subcommand)]
        action: VaultAction,
    },
    /// Manage family member identity profiles inside the encrypted vault.
    Profile {
        #[command(subcommand)]
        action: ProfileAction,
    },
    /// Manage Gmail / SMTP+IMAP mailboxes stored encrypted in the vault.
    Mailbox {
        #[command(subcommand)]
        action: MailboxAction,
    },
    /// Load, validate, or import declarative broker registries.
    Registry {
        #[command(subcommand)]
        action: RegistryAction,
    },
    /// Queue and manage per-broker deletion/opt-out requests.
    Request {
        #[command(subcommand)]
        action: RequestAction,
    },
    /// Preview (dry-run by default) or send queued email deletion requests via Gmail SMTP.
    Dispatch {
        /// Profile UUID (auto-selected if only one profile exists).
        #[arg(long)]
        profile_id: Option<Uuid>,
        /// Optional override mailbox UUID.
        #[arg(long)]
        mailbox_id: Option<Uuid>,
        /// Actually send emails over SMTP and archive them in SQLCipher (omit for safe dry-run).
        #[arg(long, default_value_t = false)]
        live: bool,
        /// Maximum number of emails to process in this run.
        #[arg(long, default_value_t = 10)]
        limit: usize,
        /// PII disclosure stage: `initial` (minimal PII, default) or `verification`.
        #[arg(long, default_value = "initial")]
        stage: String,
        /// Optional directory to write dry-run `.eml` preview files for inspection.
        #[arg(long)]
        out_dir: Option<PathBuf>,
        /// Print full rendered email bodies during dry-run preview.
        #[arg(long, default_value_t = false)]
        print_body: bool,
        /// Also dispatch `overdue` requests as follow-up emails.
        #[arg(long, default_value_t = false)]
        include_followups: bool,
        /// Follow-up SLA window (days) used when re-sending an `overdue` request.
        #[arg(long, default_value_t = 15)]
        follow_up_days: u16,
    },
    /// Enforce SLA deadlines, non-compliance escalation, and 90/180-day re-check cycles.
    Maintain {
        /// Maximum send attempts (initial + follow-ups) before marking overdue -> non_compliant.
        #[arg(long, default_value_t = 3)]
        max_attempts: u32,
        /// Follow-up SLA window in days.
        #[arg(long, default_value_t = 15)]
        follow_up_days: u16,
        /// Keep expired removed/no_record requests in `recheck_due` instead of auto-requeueing.
        #[arg(long, default_value_t = false)]
        no_auto_requeue: bool,
    },
    /// Run headless lifecycle maintenance, IMAP polling, and optional live auto-dispatch.
    Daemon(Box<DaemonArgs>),
    /// Inspect archived `.eml` receipts stored encrypted in the SQLCipher vault.
    Message {
        #[command(subcommand)]
        action: MessageAction,
    },
    /// Poll Gmail IMAP for broker replies, classify them (rules + optional local LLM), and update requests.
    Poll(Box<PollArgs>),
    /// Inspect synced inbound broker replies and surface verification links.
    Inbox {
        #[command(subcommand)]
        action: InboxAction,
    },
    /// Test the offline rule-based reply classifier & PII redactor on sample text.
    ClassifyTest {
        #[arg(long, default_value = "privacy@examplebroker.com")]
        from: String,
        #[arg(long)]
        subject: String,
        #[arg(long)]
        body: String,
    },
    /// Show the high-impact US federal & industry opt-out checklist.
    Checklist,
    /// Show overall vault & removal status summary.
    Status,
    /// Run the embedded local web dashboard for family LAN / Tailscale access.
    Serve(Box<ServeArgs>),
}

#[derive(clap::Args)]
struct DaemonArgs {
    /// Minutes between scheduler ticks (minimum 1 minute).
    #[arg(long, env = "ENKRYPTOS_POLL_INTERVAL_MINS", default_value_t = 15)]
    poll_interval_mins: u64,
    /// Enable live SMTP dispatch of queued and overdue follow-up emails (off by default).
    #[arg(long, env = "ENKRYPTOS_AUTO_DISPATCH", default_value_t = false)]
    auto_dispatch: bool,
    /// Maximum live emails sent per profile per tick when `--auto-dispatch` is enabled.
    #[arg(long, default_value_t = 5)]
    max_batch: usize,
    /// Maximum send attempts before marking overdue -> non_compliant.
    #[arg(long, default_value_t = 3)]
    max_attempts: u32,
    /// Follow-up SLA window in days.
    #[arg(long, default_value_t = 15)]
    follow_up_days: u16,
    /// Keep expired removed/no_record requests in `recheck_due` instead of auto-requeueing.
    #[arg(long, default_value_t = false)]
    no_auto_requeue: bool,
    /// Run a single maintenance/poll/dispatch tick and exit (for cron or systemd timers).
    #[arg(long, default_value_t = false)]
    once: bool,
    /// Optional OpenAI-compatible / Ollama base URL for classifying ambiguous replies.
    #[arg(long, env = "ENKRYPTOS_LLM_URL")]
    llm_url: Option<String>,
    /// Model name to use when `--llm-url` is set.
    #[arg(long, env = "ENKRYPTOS_LLM_MODEL", default_value = "llama3.2")]
    llm_model: String,
    /// Optional Bearer API key for the LLM endpoint.
    #[arg(long, env = "ENKRYPTOS_LLM_API_KEY", hide_env_values = true)]
    llm_api_key: Option<String>,
}

#[derive(clap::Args)]
struct ServeArgs {
    /// Address and port to bind (default loopback only; use 0.0.0.0:8080 behind Tailscale/Caddy).
    #[arg(long, env = "ENKRYPTOS_BIND", default_value = "127.0.0.1:8080")]
    bind: SocketAddr,
    /// Directory containing starter YAML broker definitions for the UI import button.
    #[arg(long, default_value = "./brokers/starter")]
    starter_dir: PathBuf,
    /// Idle/absolute session timeout in minutes.
    #[arg(long, default_value_t = 30)]
    session_timeout_mins: u64,
    /// Force Secure/__Host- cookies (enable when serving behind HTTPS / Caddy / Tailscale Serve).
    #[arg(long, env = "ENKRYPTOS_SECURE_COOKIES", default_value_t = false)]
    secure_cookies: bool,
    /// Minutes between background maintenance/IMAP ticks (minimum 1 minute).
    #[arg(long, env = "ENKRYPTOS_POLL_INTERVAL_MINS", default_value_t = 15)]
    poll_interval_mins: u64,
    /// Enable live SMTP auto-dispatch during background ticks (off by default).
    #[arg(long, env = "ENKRYPTOS_AUTO_DISPATCH", default_value_t = false)]
    auto_dispatch: bool,
    /// Disable the integrated background scheduler task.
    #[arg(long, default_value_t = false)]
    no_scheduler: bool,
    /// Maximum send attempts before marking overdue -> non_compliant.
    #[arg(long, default_value_t = 3)]
    max_attempts: u32,
    /// Follow-up SLA window in days.
    #[arg(long, default_value_t = 15)]
    follow_up_days: u16,
    /// Optional OpenAI-compatible / Ollama base URL for classifying ambiguous replies.
    #[arg(long, env = "ENKRYPTOS_LLM_URL")]
    llm_url: Option<String>,
    /// Model name to use when `--llm-url` is set.
    #[arg(long, env = "ENKRYPTOS_LLM_MODEL", default_value = "llama3.2")]
    llm_model: String,
    /// Optional Bearer API key for the LLM endpoint.
    #[arg(long, env = "ENKRYPTOS_LLM_API_KEY", hide_env_values = true)]
    llm_api_key: Option<String>,
}

#[derive(clap::Args)]
struct PollArgs {
    /// Mailbox UUID to poll (polls all configured mailboxes if omitted).
    #[arg(long)]
    mailbox_id: Option<Uuid>,
    /// IMAP folder to poll (defaults to INBOX).
    #[arg(long, default_value = "INBOX")]
    folder: String,
    /// Maximum new messages to fetch per mailbox in this run.
    #[arg(long, default_value_t = 50)]
    limit: usize,
    /// Minimum confidence required to auto-transition a matched request status.
    #[arg(long, default_value_t = 0.80)]
    auto_apply_threshold: f32,
    /// Optional OpenAI-compatible / Ollama base URL for classifying ambiguous replies (PII scrubbed first).
    #[arg(long, env = "ENKRYPTOS_LLM_URL")]
    llm_url: Option<String>,
    /// Model name to use when `--llm-url` is set (e.g., `llama3.2`, `qwen2.5:7b`).
    #[arg(long, env = "ENKRYPTOS_LLM_MODEL", default_value = "llama3.2")]
    llm_model: String,
    /// Optional Bearer API key for the LLM endpoint (not needed for local Ollama).
    #[arg(long, env = "ENKRYPTOS_LLM_API_KEY", hide_env_values = true)]
    llm_api_key: Option<String>,
}

#[derive(Subcommand)]
enum InboxAction {
    /// List received broker replies stored encrypted in the vault.
    List {
        /// Filter by classification (e.g., `verification_needed`, `removed`, `needs_human_review`).
        #[arg(long)]
        classification: Option<String>,
        #[arg(long, default_value_t = 30)]
        limit: usize,
        /// Show extracted verification/opt-out URLs prominently.
        #[arg(long, default_value_t = true)]
        show_links: bool,
        /// Show full parsed reply text.
        #[arg(long, default_value_t = false)]
        show_body: bool,
    },
}

#[derive(Subcommand)]
enum MessageAction {
    /// List archived sent emails (optionally filtered by request reference code).
    List {
        #[arg(long)]
        reference: Option<String>,
        /// Print the full raw RFC 5322 `.eml` body from the encrypted vault.
        #[arg(long, default_value_t = false)]
        show_eml: bool,
    },
}

#[derive(Subcommand)]
enum VaultAction {
    /// Create a new SQLCipher-encrypted vault protected by Argon2id.
    Init,
    /// Create an online encrypted backup of the vault and its companion `.salt` file.
    Backup {
        /// Destination SQLCipher backup database path.
        #[arg(long)]
        out: PathBuf,
    },
    /// Rotate the vault master passphrase and companion `.salt` atomically via SQLCipher `PRAGMA rekey`.
    Rekey {
        /// Optional new passphrase (avoid on shared hosts; prefer prompt or `--new-passphrase-file`).
        #[arg(long, hide_env_values = true)]
        new_passphrase: Option<String>,
        /// Optional file containing the new passphrase.
        #[arg(long)]
        new_passphrase_file: Option<PathBuf>,
    },
    /// Show recent audit events recorded in the vault.
    Audit {
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
}

#[derive(clap::Args)]
struct ProfileAddArgs {
    #[arg(long)]
    full_name: String,
    #[arg(long)]
    email: Vec<String>,
    #[arg(long)]
    phone: Vec<String>,
    #[arg(long)]
    alias: Vec<String>,
    #[arg(long)]
    street: Option<String>,
    #[arg(long)]
    city: String,
    #[arg(long, default_value = "NY")]
    state: String,
    #[arg(long)]
    postal_code: String,
    #[arg(long, default_value = "US-NY")]
    jurisdiction: String,
    /// Mark profile as under 18 (activates NY Child Data Protection Act GBL Art. 39-FF template).
    #[arg(long, default_value_t = false)]
    minor: bool,
}

#[derive(Subcommand)]
enum ProfileAction {
    /// Add a family member profile (defaults to US-NY jurisdiction).
    Add(Box<ProfileAddArgs>),
    /// Bind a default Gmail / SMTP+IMAP mailbox to a family profile.
    AssignMailbox {
        #[arg(long)]
        profile_id: Uuid,
        #[arg(long)]
        mailbox_id: Uuid,
    },
    /// Delete a family profile and its cascaded requests, sent receipts, and checklist items.
    Delete {
        #[arg(long)]
        id: Uuid,
    },
    /// List stored family profiles (minimal summary; full PII stays in vault).
    List,
}

#[derive(Subcommand)]
enum MailboxAction {
    /// Add a Gmail account using a 2FA App Password (stored encrypted inside SQLCipher).
    AddGmail {
        #[arg(long, default_value = "Family Gmail")]
        label: String,
        #[arg(long)]
        email: String,
        /// App Password via env var or prompted interactively if omitted.
        #[arg(long, env = "ENKRYPTOS_GMAIL_APP_PASSWORD", hide_env_values = true)]
        app_password: Option<String>,
        /// Conservative daily cap to protect Gmail sender reputation (1..=100).
        #[arg(long, default_value_t = 20)]
        daily_limit: u16,
    },
    /// Update an existing mailbox configuration and optionally rotate its App Password.
    Update {
        #[arg(long)]
        id: Uuid,
        #[arg(long)]
        label: Option<String>,
        #[arg(long)]
        email: Option<String>,
        /// Daily send limit (clamped to 1..=100).
        #[arg(long)]
        daily_limit: Option<u16>,
        /// Enable or disable Gmail plus-addressing in Reply-To.
        #[arg(long)]
        plus_addressing: Option<bool>,
        /// Prompt interactively for a new Gmail App Password (unless `--app-password` is given).
        #[arg(long, default_value_t = false)]
        rotate_password: bool,
        /// Replacement Gmail App Password.
        #[arg(long, hide_env_values = true)]
        app_password: Option<String>,
    },
    /// Delete a configured mailbox and clear any profile default pointing to it.
    Delete {
        #[arg(long)]
        id: Uuid,
    },
    /// List configured mailboxes (secrets redacted).
    List,
}

#[derive(Subcommand)]
enum RegistryAction {
    /// Validate all YAML broker files in a directory without touching any vault.
    Validate {
        #[arg(long, default_value = "./brokers/starter")]
        dir: PathBuf,
    },
    /// Load and upsert YAML broker files from a directory into the vault.
    ImportDir {
        #[arg(long, default_value = "./brokers/starter")]
        dir: PathBuf,
    },
    /// Import registered data brokers from an official California CPPA CSV export.
    ImportCaCsv {
        #[arg(long)]
        csv: PathBuf,
    },
    /// List brokers currently stored in the vault.
    List {
        #[arg(long)]
        tier: Option<u8>,
    },
}

#[derive(Subcommand)]
enum RequestAction {
    /// Queue requests for a profile across all brokers in a given tier (1, 2, or 3).
    Queue {
        /// Profile UUID (if omitted and only 1 profile exists, selects it automatically).
        #[arg(long)]
        profile_id: Option<Uuid>,
        #[arg(long, default_value_t = 1)]
        tier: u8,
    },
    /// List tracked requests and their current lifecycle state.
    List {
        #[arg(long)]
        profile_id: Option<Uuid>,
        #[arg(long)]
        status: Option<String>,
    },
    /// Manually transition a request by its reference code (e.g., ENK-A1B2C3D4).
    Transition {
        #[arg(long)]
        reference: String,
        #[arg(long)]
        status: String,
        #[arg(long)]
        note: Option<String>,
    },
}

fn resolve_non_interactive_passphrase(
    cli_pass: Option<&str>,
    pass_file: Option<&Path>,
) -> Result<Option<Zeroizing<String>>> {
    if let Some(p) = cli_pass {
        if p.is_empty() {
            bail!("passphrase cannot be empty");
        }
        return Ok(Some(Zeroizing::new(p.to_string())));
    }
    if let Some(path) = pass_file {
        let raw = Zeroizing::new(
            std::fs::read_to_string(path)
                .with_context(|| format!("failed to read passphrase file {}", path.display()))?,
        );
        let trimmed = raw.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            bail!("passphrase file {} is empty", path.display());
        }
        return Ok(Some(Zeroizing::new(trimmed.to_string())));
    }
    if let Some(cred_dir) = std::env::var_os("CREDENTIALS_DIRECTORY") {
        let cred_path = Path::new(&cred_dir).join("vault-passphrase");
        if cred_path.is_file() {
            let raw = Zeroizing::new(
                std::fs::read_to_string(&cred_path).with_context(|| {
                    format!(
                        "failed to read systemd credential file {}",
                        cred_path.display()
                    )
                })?,
            );
            let trimmed = raw.trim_end_matches(['\r', '\n']);
            if !trimmed.is_empty() {
                return Ok(Some(Zeroizing::new(trimmed.to_string())));
            }
        }
    }
    Ok(None)
}

fn read_passphrase(
    provided: Option<&str>,
    pass_file: Option<&Path>,
    confirm: bool,
) -> Result<Zeroizing<String>> {
    if let Some(p) = resolve_non_interactive_passphrase(provided, pass_file)? {
        return Ok(p);
    }
    let first = Zeroizing::new(rpassword::prompt_password("Vault passphrase: ")?);
    if first.is_empty() {
        bail!("passphrase cannot be empty");
    }
    if confirm {
        let second = Zeroizing::new(rpassword::prompt_password("Confirm passphrase: ")?);
        if *first != *second {
            bail!("passphrases do not match");
        }
    }
    Ok(first)
}

fn open_vault(path: &Path, passphrase: Option<&str>, pass_file: Option<&Path>) -> Result<Vault> {
    let pass = read_passphrase(passphrase, pass_file, false)?;
    Vault::open(path, &pass).with_context(|| format!("failed to unlock vault at {}", path.display()))
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()),
        )
        .init();

    let cli = Cli::parse();

    match cli.command {
        Commands::Vault { action } => match action {
            VaultAction::Init => {
                let pass = read_passphrase(
                    cli.passphrase.as_deref(),
                    cli.passphrase_file.as_deref(),
                    true,
                )?;
                let _vault = Vault::init(&cli.vault, &pass)?;
                println!("Initialized encrypted SQLCipher vault at {}", cli.vault.display());
            }
            VaultAction::Backup { out } => {
                let vault = open_vault(&cli.vault, cli.passphrase.as_deref(), cli.passphrase_file.as_deref())?;
                vault.backup_to(&out)?;
                println!(
                    "Created encrypted vault backup at {} (keep companion {}.salt with it).",
                    out.display(),
                    out.display()
                );
            }
            VaultAction::Rekey {
                new_passphrase,
                new_passphrase_file,
            } => {
                let mut vault = open_vault(&cli.vault, cli.passphrase.as_deref(), cli.passphrase_file.as_deref())?;
                let new_pass = if let Some(p) = new_passphrase {
                    if p.is_empty() {
                        bail!("new passphrase cannot be empty");
                    }
                    Zeroizing::new(p)
                } else if let Some(path) = new_passphrase_file {
                    let raw = Zeroizing::new(
                        std::fs::read_to_string(&path).with_context(|| {
                            format!("failed to read new passphrase file {}", path.display())
                        })?,
                    );
                    let trimmed = raw.trim_end_matches(['\r', '\n']);
                    if trimmed.is_empty() {
                        bail!("new passphrase file {} is empty", path.display());
                    }
                    Zeroizing::new(trimmed.to_string())
                } else {
                    let first = Zeroizing::new(rpassword::prompt_password("New vault passphrase: ")?);
                    if first.is_empty() {
                        bail!("new passphrase cannot be empty");
                    }
                    let second =
                        Zeroizing::new(rpassword::prompt_password("Confirm new passphrase: ")?);
                    if *first != *second {
                        bail!("new passphrases do not match");
                    }
                    first
                };
                vault.rekey(&new_pass)?;
                println!(
                    "Rotated master passphrase and companion .salt atomically for {}.",
                    cli.vault.display()
                );
            }
            VaultAction::Audit { limit } => {
                let vault = open_vault(&cli.vault, cli.passphrase.as_deref(), cli.passphrase_file.as_deref())?;
                for ev in vault.recent_audit_events(limit)? {
                    println!(
                        "[{}] {:<20} {:<14} {}",
                        ev.created_at.format("%Y-%m-%d %H:%M:%S"),
                        ev.event_type,
                        ev.entity_id.as_deref().unwrap_or("-"),
                        ev.detail
                    );
                }
            }
        },

        Commands::Profile { action } => match action {
            ProfileAction::Add(args) => {
                let ProfileAddArgs {
                    full_name,
                    email,
                    phone,
                    alias,
                    street,
                    city,
                    state,
                    postal_code,
                    jurisdiction,
                    minor,
                } = *args;
                if email.is_empty() {
                    bail!("at least one --email is required");
                }
                let vault = open_vault(&cli.vault, cli.passphrase.as_deref(), cli.passphrase_file.as_deref())?;
                let jur = Jurisdiction::from_code(&jurisdiction);
                let now = Utc::now();
                let profile = Profile {
                    id: Uuid::new_v4(),
                    full_name,
                    aliases: alias,
                    emails: email,
                    phones: phone,
                    addresses: vec![Address {
                        street,
                        city,
                        state,
                        postal_code,
                        country: "US".into(),
                        is_current: true,
                    }],
                    jurisdiction: jur.clone(),
                    is_minor: minor,
                    default_mailbox_id: None,
                    created_at: now,
                    updated_at: now,
                };
                vault.upsert_profile(&profile)?;
                println!(
                    "Saved profile {} (jurisdiction={}, template={})",
                    profile.id,
                    jur,
                    jur.default_template_key(minor)
                );
            }
            ProfileAction::AssignMailbox {
                profile_id,
                mailbox_id,
            } => {
                let vault = open_vault(&cli.vault, cli.passphrase.as_deref(), cli.passphrase_file.as_deref())?;
                let updated = vault.assign_profile_mailbox(profile_id, mailbox_id)?;
                println!(
                    "Assigned mailbox {} as default for profile {} ({})",
                    mailbox_id, updated.id, updated.full_name
                );
            }
            ProfileAction::Delete { id } => {
                let vault = open_vault(&cli.vault, cli.passphrase.as_deref(), cli.passphrase_file.as_deref())?;
                if !vault.delete_profile(id)? {
                    bail!("profile {id} not found");
                }
                println!("Deleted profile {id}.");
            }
            ProfileAction::List => {
                let vault = open_vault(&cli.vault, cli.passphrase.as_deref(), cli.passphrase_file.as_deref())?;
                let profiles = vault.list_profiles()?;
                if profiles.is_empty() {
                    println!("No family profiles stored yet.");
                } else {
                    for p in profiles {
                        println!(
                            "{} | {} | {} | minor={} | template={}",
                            p.id,
                            p.full_name,
                            p.jurisdiction,
                            p.is_minor,
                            p.jurisdiction.default_template_key(p.is_minor)
                        );
                    }
                }
            }
        },

        Commands::Mailbox { action } => match action {
            MailboxAction::AddGmail {
                label,
                email,
                app_password,
                daily_limit,
            } => {
                let vault = open_vault(&cli.vault, cli.passphrase.as_deref(), cli.passphrase_file.as_deref())?;
                let secret = match app_password {
                    Some(s) if !s.is_empty() => Zeroizing::new(s),
                    _ => Zeroizing::new(rpassword::prompt_password("Gmail App Password: ")?),
                };
                if secret.trim().is_empty() {
                    bail!("Gmail App Password cannot be empty");
                }
                let mailbox = MailboxConfig::gmail_app_password(
                    label,
                    email,
                    secret.trim().to_string(),
                    daily_limit,
                );
                vault.upsert_mailbox(&mailbox)?;
                println!(
                    "Saved encrypted Gmail mailbox {} (`{}`) with daily cap {}",
                    mailbox.id, mailbox.label, mailbox.daily_send_limit
                );
            }
            MailboxAction::Update {
                id,
                label,
                email,
                daily_limit,
                plus_addressing,
                rotate_password,
                app_password,
            } => {
                let vault = open_vault(&cli.vault, cli.passphrase.as_deref(), cli.passphrase_file.as_deref())?;
                let Some(mut mb) = vault.get_mailbox(id)? else {
                    bail!("mailbox {id} not found");
                };
                if let Some(l) = label {
                    let trimmed = l.trim();
                    if trimmed.is_empty() {
                        bail!("mailbox label cannot be empty");
                    }
                    mb.label = trimmed.to_string();
                }
                if let Some(e) = email {
                    let trimmed = e.trim();
                    if trimmed.is_empty() {
                        bail!("mailbox email cannot be empty");
                    }
                    mb.email_address = trimmed.to_string();
                }
                if let Some(cap) = daily_limit {
                    mb.daily_send_limit = cap.clamp(1, 100);
                }
                if let Some(plus) = plus_addressing {
                    mb.use_plus_addressing = plus;
                }
                let new_secret = match app_password {
                    Some(s) => {
                        let z = Zeroizing::new(s.trim().to_string());
                        if z.is_empty() {
                            bail!("app password cannot be empty");
                        }
                        Some(z)
                    }
                    None if rotate_password => {
                        let z = Zeroizing::new(
                            rpassword::prompt_password("New Gmail App Password: ")?
                                .trim()
                                .to_string(),
                        );
                        if z.is_empty() {
                            bail!("app password cannot be empty");
                        }
                        Some(z)
                    }
                    None => None,
                };
                if let Some(secret) = new_secret {
                    mb.auth = AuthMechanism::AppPassword {
                        secret: secret.as_str().to_string(),
                    };
                }
                vault.upsert_mailbox(&mb)?;
                println!(
                    "Updated mailbox {} (`{}`) | {} | cap={}/day | plus_addressing={}",
                    mb.id, mb.label, mb.email_address, mb.daily_send_limit, mb.use_plus_addressing
                );
            }
            MailboxAction::Delete { id } => {
                let mut vault = open_vault(&cli.vault, cli.passphrase.as_deref(), cli.passphrase_file.as_deref())?;
                if !vault.delete_mailbox(id)? {
                    bail!("mailbox {id} not found");
                }
                println!("Deleted mailbox {id}.");
            }
            MailboxAction::List => {
                let vault = open_vault(&cli.vault, cli.passphrase.as_deref(), cli.passphrase_file.as_deref())?;
                let boxes = vault.list_mailboxes()?;
                if boxes.is_empty() {
                    println!("No mailboxes configured yet.");
                } else {
                    for b in boxes {
                        println!(
                            "{} | {} | {} | {}:{} | cap={}/day",
                            b.id, b.label, b.email_address, b.smtp_host, b.smtp_port, b.daily_send_limit
                        );
                    }
                }
            }
        },

        Commands::Registry { action } => match action {
            RegistryAction::Validate { dir } => {
                let brokers = load_brokers_from_dir(&dir)?;
                println!("Validated {} broker YAML file(s) in {}.", brokers.len(), dir.display());
            }
            RegistryAction::ImportDir { dir } => {
                let brokers = load_brokers_from_dir(&dir)?;
                let mut vault = open_vault(&cli.vault, cli.passphrase.as_deref(), cli.passphrase_file.as_deref())?;
                let count = vault.upsert_brokers(&brokers)?;
                println!("Imported {count} broker(s) from {} into vault.", dir.display());
            }
            RegistryAction::ImportCaCsv { csv } => {
                let brokers = import_ca_cppa_csv(&csv)?;
                let mut vault = open_vault(&cli.vault, cli.passphrase.as_deref(), cli.passphrase_file.as_deref())?;
                let count = vault.upsert_brokers(&brokers)?;
                println!(
                    "Imported {count} registered broker(s) from California CPPA CSV {}.",
                    csv.display()
                );
            }
            RegistryAction::List { tier } => {
                let tier_filter = tier.map(Tier::try_from).transpose().map_err(anyhow::Error::msg)?;
                let vault = open_vault(&cli.vault, cli.passphrase.as_deref(), cli.passphrase_file.as_deref())?;
                let brokers = vault.list_brokers(tier_filter)?;
                for b in brokers {
                    let ch = b
                        .primary_email()
                        .or_else(|| b.primary_web_form())
                        .unwrap_or("-");
                    println!(
                        "T{} | {:<22} | {:<28} | {}",
                        u8::from(b.tier),
                        b.id,
                        b.name,
                        ch
                    );
                }
            }
        },

        Commands::Request { action } => match action {
            RequestAction::Queue { profile_id, tier } => {
                let tier_enum = Tier::try_from(tier).map_err(anyhow::Error::msg)?;
                let mut vault = open_vault(&cli.vault, cli.passphrase.as_deref(), cli.passphrase_file.as_deref())?;
                let pid = match profile_id {
                    Some(id) => id,
                    None => {
                        let profiles = vault.list_profiles()?;
                        if profiles.len() == 1 {
                            profiles[0].id
                        } else {
                            bail!(
                                "specify --profile-id (found {} profiles in vault)",
                                profiles.len()
                            );
                        }
                    }
                };
                let added = vault.queue_requests_for_tier(pid, tier_enum)?;
                println!("Queued {added} new Tier-{tier} request(s) for profile {pid}.");
            }
            RequestAction::List { profile_id, status } => {
                let st_filter = match status {
                    Some(ref s) => Some(
                        RequestStatus::parse_str(s)
                            .ok_or_else(|| anyhow::anyhow!("unknown status `{s}`"))?,
                    ),
                    None => None,
                };
                let vault = open_vault(&cli.vault, cli.passphrase.as_deref(), cli.passphrase_file.as_deref())?;
                let reqs = vault.list_requests(profile_id, st_filter)?;
                if reqs.is_empty() {
                    println!("No matching requests.");
                } else {
                    for r in reqs {
                        println!(
                            "{} | {:<22} | {:<22} | attempts={}",
                            r.reference_code, r.broker_id, r.status, r.attempt_count
                        );
                    }
                }
            }
            RequestAction::Transition {
                reference,
                status,
                note,
            } => {
                let next = RequestStatus::parse_str(&status)
                    .ok_or_else(|| anyhow::anyhow!("unknown status `{status}`"))?;
                let vault = open_vault(&cli.vault, cli.passphrase.as_deref(), cli.passphrase_file.as_deref())?;
                let updated = vault.transition_request_by_ref(&reference, next, note)?;
                println!(
                    "Updated {} ({}) -> {}",
                    updated.reference_code, updated.broker_id, updated.status
                );
            }
        },

        Commands::Dispatch {
            profile_id,
            mailbox_id,
            live,
            limit,
            stage,
            out_dir,
            print_body,
            include_followups,
            follow_up_days,
        } => {
            let disclosure_stage = match stage.to_ascii_lowercase().as_str() {
                "initial" => DisclosureStage::Initial,
                "verification" => DisclosureStage::Verification,
                other => bail!("invalid --stage `{other}`: expected `initial` or `verification`"),
            };
            let mut vault = open_vault(&cli.vault, cli.passphrase.as_deref(), cli.passphrase_file.as_deref())?;
            let pid = match profile_id {
                Some(id) => id,
                None => {
                    let profiles = vault.list_profiles()?;
                    if profiles.len() == 1 {
                        profiles[0].id
                    } else {
                        bail!(
                            "specify --profile-id (found {} profiles in vault)",
                            profiles.len()
                        );
                    }
                }
            };

            let engine = if live {
                DispatchEngine::live_gmail()
            } else {
                DispatchEngine::dry_run()
            };
            let opts = DispatchOptions {
                dry_run: !live,
                max_batch: limit,
                disclosure_stage,
                preview_out_dir: out_dir,
                include_overdue_followups: include_followups,
                follow_up_sla_days: Some(follow_up_days),
                ..Default::default()
            };

            let report = engine
                .dispatch_queued_for_profile(&mut vault, pid, mailbox_id, &opts)
                .await?;

            let mode = if report.dry_run { "DRY-RUN" } else { "LIVE" };
            println!(
                "[{mode}] Mailbox: {} (24h sent before run: {}/{})",
                report.mailbox_email, report.sent_in_last_24h_before, report.daily_limit
            );

            for item in &report.items {
                match item {
                    DispatchItemOutcome::DryRunPreview {
                        reference_code,
                        broker_id,
                        recipient_email,
                        reply_to,
                        subject,
                        template_key,
                        disclosed_fields,
                        body_text,
                        preview_file,
                    } => {
                        println!(
                            "  PREVIEW | {reference_code} | {broker_id:<18} -> {recipient_email} | reply-to={reply_to} | tmpl={template_key} | pii={disclosed_fields:?}"
                        );
                        if let Some(p) = preview_file {
                            println!("            saved: {}", p.display());
                        }
                        if print_body {
                            println!("--- Subject: {subject} ---\n{body_text}---\n");
                        }
                    }
                    DispatchItemOutcome::Sent {
                        reference_code,
                        broker_id,
                        recipient_email,
                        message_id,
                        template_key,
                        disclosed_fields,
                    } => {
                        println!(
                            "  SENT    | {reference_code} | {broker_id:<18} -> {recipient_email} | tmpl={template_key} | pii={disclosed_fields:?} | msg={message_id}"
                        );
                    }
                    DispatchItemOutcome::SkippedWebFormOnly {
                        reference_code,
                        broker_id,
                        web_form_url,
                    } => {
                        println!(
                            "  WEBONLY | {reference_code} | {broker_id:<18} (use web-form queue: {})",
                            web_form_url.as_deref().unwrap_or("-")
                        );
                    }
                    DispatchItemOutcome::SkippedDailyCapReached {
                        reference_code,
                        broker_id,
                    } => {
                        println!(
                            "  CAP-HIT | {reference_code} | {broker_id:<18} (deferred until 24h window resets)"
                        );
                    }
                    DispatchItemOutcome::Failed {
                        reference_code,
                        broker_id,
                        error,
                    } => {
                        println!("  FAILED  | {reference_code} | {broker_id:<18} | {error}");
                    }
                }
            }

            println!(
                "Summary: sent={}, previews={}, web_form_only={}, daily_cap_deferred={}",
                report.sent_count(),
                report.preview_count(),
                report.skipped_web_only_count(),
                report.skipped_cap_count()
            );
        }

        Commands::Message { action } => match action {
            MessageAction::List {
                reference,
                show_eml,
            } => {
                let vault = open_vault(&cli.vault, cli.passphrase.as_deref(), cli.passphrase_file.as_deref())?;
                let msgs = vault.list_sent_messages(reference.as_deref())?;
                if msgs.is_empty() {
                    println!("No archived sent messages found.");
                } else {
                    for m in msgs {
                        println!(
                            "[{}] {} | {} -> {} | tmpl={} | stage={} | {}",
                            m.sent_at.format("%Y-%m-%d %H:%M"),
                            m.broker_id,
                            m.message_id,
                            m.recipient_email,
                            m.template_key,
                            m.disclosure_stage,
                            m.subject
                        );
                        if show_eml {
                            println!("--- RAW EML ---\n{}\n--- END EML ---\n", m.raw_eml);
                        }
                    }
                }
            }
        },

        Commands::Poll(args) => {
            let PollArgs {
                mailbox_id,
                folder,
                limit,
                auto_apply_threshold,
                llm_url,
                llm_model,
                llm_api_key,
            } = *args;
            let mut vault = open_vault(&cli.vault, cli.passphrase.as_deref(), cli.passphrase_file.as_deref())?;

            let llm_fallback: Option<Arc<dyn ReplyClassifier>> = match llm_url {
                Some(url) if !url.trim().is_empty() => {
                    let mut cfg = LlmConfig::ollama(url, llm_model);
                    cfg.api_key = llm_api_key;
                    let clf = OpenAiCompatibleClassifier::new(cfg)?;
                    Some(Arc::new(clf))
                }
                _ => None,
            };

            let target_ids: Vec<Uuid> = match mailbox_id {
                Some(id) => vec![id],
                None => vault.list_mailboxes()?.into_iter().map(|m| m.id).collect(),
            };
            if target_ids.is_empty() {
                bail!("no mailboxes configured yet; run `enkryptos mailbox add-gmail` first");
            }

            let engine = ReplySyncEngine::gmail(llm_fallback);
            let opts = PollOptions {
                folder,
                max_messages: limit,
                auto_apply_threshold,
                ..Default::default()
            };

            for mid in target_ids {
                let report = engine.poll_mailbox(&mut vault, mid, &opts).await?;
                println!(
                    "[POLL] {} ({}) — fetched={}, skipped_seen={}, matched={}, transitioned={}",
                    report.mailbox_email,
                    report.folder,
                    report.fetched_count,
                    report.skipped_already_seen,
                    report.matched_count(),
                    report.transitioned_count()
                );
                for item in &report.processed {
                    println!(
                        "  UID {:<6} | {:<22} ({:.2} via {}) | ref={:<12} | broker={:<16} | transitioned={}",
                        item.imap_uid,
                        format!("{:?}", item.classification),
                        item.confidence,
                        item.classifier_name,
                        item.matched_reference_code.as_deref().unwrap_or("-"),
                        item.matched_broker_id.as_deref().unwrap_or("-"),
                        item.transitioned
                    );
                    for link in &item.extracted_links {
                        println!("             LINK: {link}");
                    }
                }
            }
        }

        Commands::Inbox { action } => match action {
            InboxAction::List {
                classification,
                limit,
                show_links,
                show_body,
            } => {
                let vault = open_vault(&cli.vault, cli.passphrase.as_deref(), cli.passphrase_file.as_deref())?;
                let replies = vault.list_received_replies(classification.as_deref(), limit)?;
                if replies.is_empty() {
                    println!("No received replies matching filter.");
                } else {
                    for r in replies {
                        println!(
                            "[{}] {:<22} ({:.2}) | ref={:<12} | broker={:<16} | from={} | {}",
                            r.received_at.format("%Y-%m-%d %H:%M"),
                            r.classification,
                            r.confidence,
                            r.matched_reference_code.as_deref().unwrap_or("-"),
                            r.matched_broker_id.as_deref().unwrap_or("-"),
                            r.from_address,
                            r.subject
                        );
                        println!("    summary: {}", r.summary);
                        if show_links && !r.extracted_links.is_empty() {
                            for link in &r.extracted_links {
                                println!("    verify:  {link}");
                            }
                        }
                        if show_body {
                            println!("--- BODY ---\n{}\n--- END BODY ---\n", r.body_text);
                        }
                    }
                }
            }
        },

        Commands::ClassifyTest {
            from,
            subject,
            body,
        } => {
            let clf = RuleBasedClassifier;
            let reply = IncomingReply {
                from,
                subject,
                body_text: body.clone(),
                headers_summary: None,
            };
            let result = clf.classify(&reply).await?;
            let scrubbed = PiiRedactor::new().scrub(&body);
            println!("Classifier:     {}", result.classifier_name);
            println!("Classification: {:?}", result.classification);
            println!("Confidence:     {:.2}", result.confidence);
            println!("Ref Code:       {:?}", result.reference_code);
            println!("Links:          {:?}", result.extracted_links);
            println!("Summary:        {}", result.summary);
            println!("LLM-Safe Text:  {}", scrubbed);
        }

        Commands::Checklist => {
            println!("High-Impact US Federal & Industry Opt-Out Checklist:\n");
            for item in federal_opt_out_checklist() {
                println!("- {}", item.name);
                println!("  URL:       {}", item.url);
                println!("  Scope:     {}", item.scope);
                println!("  Frequency: {}\n", item.frequency);
            }
        }

        Commands::Status => {
            let vault = open_vault(&cli.vault, cli.passphrase.as_deref(), cli.passphrase_file.as_deref())?;
            let stats = vault.stats()?;
            println!("Enkryptōs Vault Summary ({}):", cli.vault.display());
            println!("  Family Profiles:  {}", stats.profile_count);
            println!("  Mailboxes:        {}", stats.mailbox_count);
            println!("  Brokers Loaded:   {}", stats.broker_count);
            println!("  Archived Sent:    {}", stats.sent_message_count);
            println!("  Received Replies: {}", stats.received_reply_count);
            if stats.request_counts_by_status.is_empty() {
                println!("  Requests:         0");
            } else {
                println!("  Requests by Status:");
                for (st, cnt) in stats.request_counts_by_status {
                    println!("    - {:<24} {}", st, cnt);
                }
            }
        }

        Commands::Maintain {
            max_attempts,
            follow_up_days,
            no_auto_requeue,
        } => {
            let mut vault = open_vault(
                &cli.vault,
                cli.passphrase.as_deref(),
                cli.passphrase_file.as_deref(),
            )?;
            let policy = MaintenancePolicy {
                max_attempts,
                follow_up_interval_days: Some(follow_up_days),
                auto_requeue_rechecks: !no_auto_requeue,
            };
            let report = vault.run_lifecycle_maintenance(Utc::now(), &policy)?;
            println!("Lifecycle Maintenance Complete:");
            println!("  Marked Overdue:         {}", report.marked_overdue.len());
            println!(
                "  Marked Non-Compliant:   {}",
                report.marked_non_compliant.len()
            );
            println!(
                "  Marked Recheck Due:     {}",
                report.marked_recheck_due.len()
            );
            println!(
                "  Requeued from Recheck:  {}",
                report.requeued_from_recheck.len()
            );
            println!("  Total Changes:          {}", report.total_changes());
            println!("  Pending Due Follow-Ups: {}", report.due_followups);
            println!("  Pending Queued:         {}", report.due_queued);
        }

        Commands::Daemon(args) => {
            let DaemonArgs {
                poll_interval_mins,
                auto_dispatch,
                max_batch,
                max_attempts,
                follow_up_days,
                no_auto_requeue,
                once,
                llm_url,
                llm_model,
                llm_api_key,
            } = *args;
            let mut vault = open_vault(
                &cli.vault,
                cli.passphrase.as_deref(),
                cli.passphrase_file.as_deref(),
            )?;
            let llm_fallback: Option<Arc<dyn ReplyClassifier>> =
                match llm_url.filter(|u| !u.trim().is_empty()) {
                    Some(url) => {
                        let mut cfg = LlmConfig::ollama(url, llm_model);
                        cfg.api_key = llm_api_key;
                        Some(Arc::new(OpenAiCompatibleClassifier::new(cfg)?))
                    }
                    None => None,
                };
            let sched_cfg = SchedulerConfig {
                poll_interval_secs: poll_interval_mins.max(1) * 60,
                auto_dispatch_live: auto_dispatch,
                dispatch_max_batch_per_profile: max_batch,
                maintenance_policy: MaintenancePolicy {
                    max_attempts,
                    follow_up_interval_days: Some(follow_up_days),
                    auto_requeue_rechecks: !no_auto_requeue,
                },
                ..Default::default()
            };
            let imap = Arc::new(GmailImapSource);
            let transport = Arc::new(GmailSmtpTransport);

            loop {
                let report = run_scheduler_tick(
                    &mut vault,
                    imap.clone(),
                    transport.clone(),
                    llm_fallback.clone(),
                    &sched_cfg,
                    Utc::now(),
                )
                .await?;
                println!(
                    "[{}] tick complete: overdue={}, non_compliant={}, recheck_due={}, requeued={}, mailboxes_polled={}, poll_errors={}, profiles_dispatched={}, dispatch_errors={}",
                    report.ran_at.format("%Y-%m-%d %H:%M:%S UTC"),
                    report.maintenance.marked_overdue.len(),
                    report.maintenance.marked_non_compliant.len(),
                    report.maintenance.marked_recheck_due.len(),
                    report.maintenance.requeued_from_recheck.len(),
                    report.poll_reports.len(),
                    report.poll_errors.len(),
                    report.dispatch_reports.len(),
                    report.dispatch_errors.len(),
                );
                if once {
                    break;
                }
                let sleep = tokio::time::sleep(Duration::from_secs(sched_cfg.poll_interval_secs));
                tokio::select! {
                    _ = sleep => {},
                    _ = daemon_shutdown_signal() => {
                        println!("Shutdown signal received; exiting daemon.");
                        break;
                    }
                }
            }
        }

        Commands::Serve(args) => {
            let ServeArgs {
                bind,
                starter_dir,
                session_timeout_mins,
                secure_cookies,
                poll_interval_mins,
                auto_dispatch,
                no_scheduler,
                max_attempts,
                follow_up_days,
                llm_url,
                llm_model,
                llm_api_key,
            } = *args;
            let llm_config = llm_url.filter(|u| !u.trim().is_empty()).map(|url| {
                let mut cfg = LlmConfig::ollama(url, llm_model);
                cfg.api_key = llm_api_key;
                cfg
            });
            let scheduler = if no_scheduler {
                None
            } else {
                Some(SchedulerConfig {
                    poll_interval_secs: poll_interval_mins.max(1) * 60,
                    auto_dispatch_live: auto_dispatch,
                    maintenance_policy: MaintenancePolicy {
                        max_attempts,
                        follow_up_interval_days: Some(follow_up_days),
                        auto_requeue_rechecks: true,
                    },
                    ..Default::default()
                })
            };

            let initial_vault = if cli.vault.exists() {
                match resolve_non_interactive_passphrase(
                    cli.passphrase.as_deref(),
                    cli.passphrase_file.as_deref(),
                )? {
                    Some(pass) => {
                        let v = Vault::open(&cli.vault, &pass).with_context(|| {
                            format!("failed to unlock vault at {}", cli.vault.display())
                        })?;
                        tracing::info!("pre-unlocked vault from non-interactive credential for background scheduler");
                        Some(v)
                    }
                    None => None,
                }
            } else {
                None
            };

            let config = WebConfig {
                vault_path: cli.vault,
                bind_addr: bind,
                starter_brokers_dir: Some(starter_dir),
                session_timeout_secs: session_timeout_mins.max(1) * 60,
                secure_cookies,
                llm_config,
                scheduler,
            };
            enkryptos_web::serve_with_initial_vault(config, initial_vault).await?;
        }
    }

    Ok(())
}

async fn daemon_shutdown_signal() {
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
}

