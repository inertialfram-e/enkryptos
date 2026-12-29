# Contributing to Enkryptōs

Thank you for helping improve Enkryptōs! Before opening a pull request, please follow these guidelines.

## License

Enkryptōs is source-available under the **MIT + No Capture License (MITNC-1.1)** (`SPDX-License-Identifier: LicenseRef-MITNC-1.1`). It is not OSI open source. See [`LICENSE`](LICENSE) for full terms. By contributing, you agree that your contributions are licensed under the same terms.

## Core Principles

1. **Honest Jurisdiction Strategy:** Never fabricate California, EU, or UK residency in templates for users in jurisdictions without a comprehensive adult consumer privacy statute (such as New York).
2. **Strict PII Minimization:** Default initial disclosures to the minimum fields needed (`full_name`, `email`, `state`). Keep street addresses and phone numbers behind `verification` unless strictly required to locate a record.
3. **Zero PII in Logs:** Never log names, email addresses, street addresses, phone numbers, passphrases, or Gmail App Passwords. Log IDs, reference codes, and aggregate counts only.
4. **No CAPTCHA Bypassing:** Web-form brokers requiring CAPTCHAs or SMS checks belong in the human-in-the-loop Tier 1 queue.
5. **Single-Binary Simplicity:** Keep the embedded web dashboard free of external CDNs and avoid runtime dependencies beyond `ca-certificates`.

## Adding or Updating Brokers

1. Copy an existing YAML definition under `brokers/starter/` and conform to `brokers/schema.json`.
2. Ensure `id` is unique, lowercase, and matches `^[a-z0-9][a-z0-9_-]{1,63}$`.
3. Validate with:
   ```bash
   cargo test -p enkryptos-registry
   ```

## Local Verification Checklist

Run these checks before submitting a PR:

```bash
# Rust lint & tests
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Installer script syntax check
bash -n deploy/install-lxc.sh

# Formal verification (TLA+ & Lean 4)
java -XX:+UseParallelGC -cp ~/.local/share/tla/tla2tools.jar tlc2.TLC \
  -workers auto -cleanup -metadir /tmp/tlc-meta-req \
  -config specs/RequestLifecycle.cfg specs/RequestLifecycle.tla
java -XX:+UseParallelGC -cp ~/.local/share/tla/tla2tools.jar tlc2.TLC \
  -workers auto -cleanup -metadir /tmp/tlc-meta-vs \
  -config specs/VaultSession.cfg specs/VaultSession.tla
(cd proofs && lake build)
```
