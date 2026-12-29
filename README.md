# Enkryptōs (`enkryptos`)

A **local-first, self-hosted, family-ready data-broker removal tool** written in Rust — built to own your personal privacy pipeline without paying recurring SaaS subscriptions or handing family PII to a third-party vendor.

> **Status:** Milestone 1 (Encrypted Vault, Multi-Profile Family Support, Declarative Broker Registry + CA CPPA CSV Importer, Request State Machine, Pluggable Rule + LLM Classifier Seam, and CLI).

---

## Why Enkryptōs?

- **Zero third-party PII custody:** Family names, previous addresses, phone numbers, emails, and Gmail App Passwords live in a single **SQLCipher (AES-256)** encrypted SQLite database derived from your master passphrase via **Argon2id**, with sensitive fields wiped from RAM via `zeroize`.
- **Single binary for Proxmox LXC:** Compiles to one binary with minimal runtime dependencies, designed for an unprivileged Debian/Ubuntu LXC container (`systemd` unit included in [`deploy/enkryptos.service`](deploy/enkryptos.service)).
- **Honest Jurisdiction Strategy (including New York):** Never falsifies state/EU residency. Uses polite universal US deletion/opt-out requests for states without a comprehensive adult statute (such as New York), automatically supports the **New York Child Data Protection Act (GBL Art. 39-FF)** for family members under 18, and tracks `jurisdiction_restricted` brokers cleanly so you can re-enable them if state law changes.
- **Tiered PII Minimization:** Avoids leaking full street addresses and phone numbers to hundreds of brokers that may not have your data. Starts with high-visibility Tier 1 people-search sites and minimal-PII Tier 2 requests.
- **Gmail-First Multi-Account Support:** Supports a dedicated Gmail per family member or a shared family privacy Gmail with plus-addressing and conservative daily sending limits (15–20/day).
- **Pluggable LLM Architecture:** Deterministic offline rule-based reply classification by default, with a `ReplyClassifier` trait and `PiiRedactor` built in so a local LLM (e.g., Ollama on Proxmox) can classify ambiguous broker replies without exposing raw PII.

---

## Workspace Structure

```text
enkryptos/
├── brokers/
│   ├── schema.json               # JSON Schema for broker YAML files
│   └── starter/                  # Curated Tier 1 & Tier 2 starter brokers
├── deploy/
│   └── enkryptos.service         # Hardened systemd unit for Proxmox LXC
└── crates/
    ├── enkryptos-core/           # Domain models, state machine, ReplyClassifier & PII redactor
    ├── enkryptos-vault/          # SQLCipher encrypted SQLite vault + Argon2id KDF
    ├── enkryptos-registry/       # YAML loader, validator, CA CPPA CSV importer
    └── enkryptos-cli/            # Single binary CLI (`enkryptos`)
```

---

## Quick Start

```bash
# Build and run tests
cargo test

# Initialize an encrypted vault
cargo run -p enkryptos-cli -- vault init --vault ./vault/enkryptos.db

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

# Add a Gmail account (App Password stored encrypted in SQLCipher)
cargo run -p enkryptos-cli -- mailbox add-gmail \
  --vault ./vault/enkryptos.db \
  --email "jane.privacy@gmail.com" \
  --daily-limit 20

# Queue Tier 1 & Tier 2 requests for a profile
cargo run -p enkryptos-cli -- request queue --vault ./vault/enkryptos.db --tier 1

# View high-impact US federal opt-out checklist
cargo run -p enkryptos-cli -- checklist
```

---

## Roadmap

- [x] **Milestone 1:** Encrypted SQLCipher vault, family profiles, Gmail mailbox config, YAML broker registry + CA CPPA CSV importer, request state machine, `ReplyClassifier` + PII redactor, CLI, Proxmox LXC systemd unit.
- [ ] **Milestone 2:** `enkryptos-templates` (MiniJinja templates) + `enkryptos-mail` rate-limited Gmail SMTP dispatcher with dry-run preview & `.eml` archiving.
- [ ] **Milestone 3:** Gmail IMAP reply poller + `enkryptos-llm` optional OpenAI-compatible/Ollama fallback classifier.
- [ ] **Milestone 4:** Embedded Axum + HTMX web dashboard for family LAN / Tailscale use & guided Tier 1 web-form queue.
- [ ] **Milestone 5:** Background daemon scheduler (follow-ups & 90/180-day re-checks), Proxmox LXC install script, and GitHub Actions CI.

---

## License

Licensed under the **MIT + No Capture License (MITNC-1.1)** (`SPDX-License-Identifier: LicenseRef-MITNC-1.1`) — a source-available license (not OSI open source) that grants MIT-style permissions to everyone except Excluded Parties. See [`LICENSE`](LICENSE) for full terms.

