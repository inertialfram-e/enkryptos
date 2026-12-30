# Enkryptōs (`enkryptos`)

A **local-first, self-hosted, family-ready data-broker removal tool** written in Rust — built to own your personal privacy pipeline without paying recurring SaaS subscriptions or handing family PII to a third-party vendor.

> **Status:** Milestone 5 + Day-2 Operations (Encrypted **Vault v5** with `UIDVALIDITY`-aware IMAP tracking, online `vault backup` & `vault rekey`, Family Profiles, Broker Registry + CA CPPA CSV Importer, MiniJinja Templates, Rate-Limited Gmail SMTP + Overdue Follow-Ups, Gmail IMAP Poller + Optional Local LLM Fallback, Embedded Axum Dashboard with full profile/mailbox CRUD, CA CPPA CSV upload, manual maintenance, verification reply preview/send, `.eml` receipt viewer, and unlock backoff throttling, Headless Daemon + `systemd-creds`, Proxmox LXC Installer, TLA+ & Lean 4 Formal Verification, and GitHub Actions CI).

---

## Why Enkryptōs?

- **Zero third-party PII custody:** Family names, previous addresses, phone numbers, emails, Gmail App Passwords, checklist progress, and archived sent/received `.eml` messages live in a single **SQLCipher (AES-256)** encrypted SQLite database derived from your master passphrase via **Argon2id**, with sensitive fields wiped from RAM via `zeroize`.
- **Single binary for Proxmox LXC:** Compiles to one binary with minimal runtime dependencies (`rustls` + bundled SQLCipher + embedded HTML/CSS/JS assets), designed for an unprivileged Debian/Ubuntu LXC container (`systemd` unit and installer in [`deploy/`](deploy/)).
- **Honest Jurisdiction Strategy (including New York):** Never falsifies state/EU residency. Uses polite universal US deletion/opt-out requests for states without a comprehensive adult statute (such as New York), automatically supports the **New York Child Data Protection Act (GBL Art. 39-FF)** for family members under 18, and tracks `jurisdiction_restricted` brokers cleanly so you can re-enable them if state law changes.
- **Tiered PII Minimization:** Avoids leaking full street addresses and phone numbers to hundreds of brokers that may not have your data. Starts with high-visibility Tier 1 people-search sites and minimal-PII Tier 2 requests.
- **Gmail-First Multi-Account Support:** Supports a dedicated Gmail per family member or a shared family privacy Gmail with plus-addressing (`Reply-To: user+enk-broker@gmail.com`) and conservative daily sending limits (15–20/day).
- **Pluggable LLM Architecture:** Deterministic offline rule-based reply classification by default, with optional fallback to any OpenAI-compatible / local Ollama endpoint (`enkryptos-llm`) after automatic `PiiRedactor` scrubbing.
- **Automated Maintenance & Re-Checks:** Enforces broker SLAs (`sent -> overdue`), escalates after max follow-up attempts (`overdue -> non_compliant`), and automatically cycles `removed` / `no_record` requests back through `recheck_due -> queued` after 90/180 days.

---

## Workspace Structure

```text
enkryptos/
├── .github/workflows/ci.yml      # Rust, broker YAML schema, LXC syntax, and TLA+/Lean 4 CI
├── brokers/
│   ├── schema.json               # JSON Schema (Draft 2020-12) for broker YAML files
│   └── starter/                  # Curated Tier 1 & Tier 2 starter brokers
├── deploy/
│   ├── enkryptos.service         # Hardened systemd unit for Proxmox LXC
│   └── install-lxc.sh            # Debian/Ubuntu Proxmox LXC installer
├── proofs/                       # Lean 4 proofs (PII minimization, state machine, URL safety)
├── specs/                        # TLA+ specs (RequestLifecycle, VaultSession)
├── CONTRIBUTING.md               # Contribution, broker YAML, and verification guide
└── crates/
    ├── enkryptos-core/           # Domain models, state machine, ReplyClassifier & PII redactor
    ├── enkryptos-vault/          # SQLCipher vault v5 + Argon2id KDF + backup/rekey + EML archive + maintenance
    ├── enkryptos-registry/       # YAML loader, validator, CA CPPA CSV importer
    ├── enkryptos-templates/      # MiniJinja jurisdiction templates + strict PII minimization
    ├── enkryptos-llm/            # Optional OpenAI-compatible / Ollama fallback classifier
    ├── enkryptos-mail/           # Gmail SMTP dispatcher, IMAPS poller, and scheduler tick engine
    ├── enkryptos-web/            # Embedded Axum family dashboard + background scheduler loop
    └── enkryptos-cli/            # Single binary CLI & daemon (`enkryptos`)
```

---

## Quick Start

```bash
# Build and run tests
cargo test

# Launch the embedded family web dashboard (creates or unlocks the vault in browser)
cargo run -p enkryptos-cli -- serve --vault ./vault/enkryptos.db --bind 127.0.0.1:8080

# Or bind on LAN behind HTTPS (Tailscale Serve / Caddy) with Secure __Host- cookies:
# enkryptos serve --vault /var/lib/enkryptos/vault.db --bind 0.0.0.0:8080 --secure-cookies

# Initialize an encrypted vault via CLI
cargo run -p enkryptos-cli -- vault init --vault ./vault/enkryptos.db

# Create an online encrypted backup (copies companion .salt automatically)
cargo run -p enkryptos-cli -- vault backup --vault ./vault/enkryptos.db --out ./backups/enkryptos-backup.db

# Rotate the vault master passphrase and .salt atomically
cargo run -p enkryptos-cli -- vault rekey --vault ./vault/enkryptos.db

# Import starter Tier 1 & Tier 2 brokers into the vault
cargo run -p enkryptos-cli -- registry import-dir --vault ./vault/enkryptos.db --dir ./brokers/starter

# Add a family profile (New York adult or minor)
cargo run -p enkryptos-cli -- profile add \
  --vault ./vault/enkryptos.db \
  --full-name "Jane Doe" \
  --email "jane.privacy@gmail.com" \
  --city "New York" \
  --state NY \
  --postal-code 10001

# Delete a profile (cascades requests, receipts, and checklist entries)
cargo run -p enkryptos-cli -- profile delete --vault ./vault/enkryptos.db --id <PROFILE_UUID>

# Add a Gmail account (App Password stored encrypted in SQLCipher)
cargo run -p enkryptos-cli -- mailbox add-gmail \
  --vault ./vault/enkryptos.db \
  --email "jane.privacy@gmail.com" \
  --daily-limit 20

# Update mailbox settings or rotate its Gmail App Password interactively
cargo run -p enkryptos-cli -- mailbox update \
  --vault ./vault/enkryptos.db \
  --id <MAILBOX_UUID> \
  --daily-limit 15 \
  --rotate-password

# Queue Tier 2 minimal-PII email requests for your profile
cargo run -p enkryptos-cli -- request queue --vault ./vault/enkryptos.db --tier 2

# Safe dry-run preview (inspect every recipient, Reply-To, and disclosed PII field before sending!)
cargo run -p enkryptos-cli -- dispatch --vault ./vault/enkryptos.db --print-body

# Send live via Gmail SMTP (include --include-followups to follow up on overdue requests)
cargo run -p enkryptos-cli -- dispatch --vault ./vault/enkryptos.db --live --limit 10 --include-followups

# Run lifecycle maintenance (SLA overdue checks, non-compliance escalation, 90/180-day re-checks)
cargo run -p enkryptos-cli -- maintain --vault ./vault/enkryptos.db

# Run headless maintenance + IMAP polling daemon (add --auto-dispatch for live sends, or --once for cron)
cargo run -p enkryptos-cli -- daemon --vault ./vault/enkryptos.db --once

# Poll Gmail IMAP for broker replies (offline rules only, or add --llm-url for local Ollama fallback)
cargo run -p enkryptos-cli -- poll --vault ./vault/enkryptos.db \
  --llm-url http://127.0.0.1:11434/v1 --llm-model llama3.2

# List replies that need a verification click
cargo run -p enkryptos-cli -- inbox list --vault ./vault/enkryptos.db --classification verification_needed

# Inspect archived sent .eml receipts from the encrypted vault
cargo run -p enkryptos-cli -- message list --vault ./vault/enkryptos.db

# View high-impact US federal opt-out checklist
cargo run -p enkryptos-cli -- checklist

# Install on an unprivileged Debian/Ubuntu Proxmox LXC container
sudo ./deploy/install-lxc.sh
```

---

## Roadmap

- [x] **Milestone 1:** Encrypted SQLCipher vault, family profiles, Gmail mailbox config, YAML broker registry + CA CPPA CSV importer, request state machine, `ReplyClassifier` + PII redactor, CLI, Proxmox LXC systemd unit.
- [x] **Milestone 2:** `enkryptos-templates` (MiniJinja templates with strict PII minimization) + `enkryptos-mail` rate-limited Gmail SMTP dispatcher (`rustls`), dry-run preview mode, and encrypted `.eml` archival in SQLCipher.
- [x] **Milestone 3:** Gmail IMAPS reply poller (`async-imap` + `tokio-rustls` + `mail-parser`), 4-level request matching cascade, verification-link extraction, and `enkryptos-llm` optional OpenAI-compatible/Ollama fallback classifier with automatic PII redaction.
- [x] **Milestone 4:** Embedded Axum local web dashboard (`enkryptos-web`) with passphrase unlock/lock, CSRF + Fetch Metadata + CSP hardening, per-family-member overview, guided Tier 1 web-form queue with minimal-PII copy buttons, inbox triage with sanitized verification links, responsive request tracker, and SQLCipher v4 federal opt-out checklist.
- [x] **Milestone 5:** Lifecycle maintenance & 90/180-day re-check scheduler, overdue follow-up dispatch, headless `daemon` & integrated `serve` background loop with graceful shutdown and `systemd-creds` support, Proxmox LXC install script, `CONTRIBUTING.md`, and GitHub Actions CI (Rust + broker YAML schema + TLA+/Lean 4 formal verification).

---

## Formal Verification (TLA+ & Lean 4)

Critical concurrency, lifecycle, PII-minimization, and URL-sanitization invariants are formally checked alongside the Rust workspace (configured via [`.formal-verify.json`](.formal-verify.json)):

- **TLA+ (`specs/`):**
  - `specs/RequestLifecycle.tla` / `.cfg` — Request state-machine edges, Gmail 24h daily cap (`DailyCapNeverExceeded`), exact sent-archive accounting (`ArchiveMatchesDispatches`), verification-stage replies (`VerificationNeeded -> InProgress`, `VerificationRequiresPriorSend`), idempotent `(uidvalidity, imap_uid)` ingestion across `UIDVALIDITY` resets (`ImapUidAppliedAtMostOnce`), and cursor coverage.
  - `specs/VaultSession.tla` / `.cfg` — Concurrent HTTP unlock/lock atomicity (`VaultLockedImpliesNoSessions`), active-session CSRF validity, revocation finality, `UnlockThrottle` backoff consistency (`ThrottleConsistent`), and Fetch Metadata + auth enforcement (`ZeroUnauthorizedAccess`).
- **Lean 4 (`proofs/`):**
  - `proofs/EnkryptosProofs/PiiMinimization.lean` — Verification-only fields never leak at `initial` disclosure; NY adults select `us_universal` and never claim CA/EU/UK/minor statutes.
  - `proofs/EnkryptosProofs/RequestStateMachine.lean` — Reflexivity, `queued` only exits to `sent`, `non_compliant` is absorbing, and `removed -> recheck_due -> queued` cycle.
  - `proofs/EnkryptosProofs/UrlSecurity.lean` — Rejects `javascript:`, `data:`, `vbscript:`, protocol-relative `//`, external `https://`, and backslashes in relative redirects.

```bash
# Run all configured Lean 4 and TLA+ checks
python3 ~/.gemini/config/skills/formal-verification/scripts/verify_stop.py --cli .

# Or invoke TLC and Lake directly
java -XX:+UseParallelGC -cp ~/.local/share/tla/tla2tools.jar tlc2.TLC \
  -workers auto -cleanup -metadir /tmp/tlc-meta \
  -config specs/RequestLifecycle.cfg specs/RequestLifecycle.tla
(cd proofs && PATH="$HOME/.elan/bin:$PATH" lake build)
```

---

## License

Licensed under the **MIT + No Capture License (MITNC-1.1)** (`SPDX-License-Identifier: LicenseRef-MITNC-1.1`) — a source-available license (not OSI open source) that grants MIT-style permissions to everyone except Excluded Parties. See [`LICENSE`](LICENSE) for full terms.


