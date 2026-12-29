use enkryptos_core::{
    Broker, BrokerCategory, BrokerChannel, PiiField, RequiredFields, Tier, VerificationMethod,
};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;
use walkdir::WalkDir;

#[derive(Debug, Error)]
pub enum RegistryError {
    #[error("I/O error reading {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("YAML parse error in {path}: {source}")]
    Yaml {
        path: PathBuf,
        #[source]
        source: serde_yaml::Error,
    },
    #[error("CSV parse error: {0}")]
    Csv(#[from] csv::Error),
    #[error("broker validation error in `{id}`: {reason}")]
    Validation { id: String, reason: String },
    #[error("duplicate broker id `{0}`")]
    DuplicateId(String),
}

/// Validate semantic invariants on a single broker definition.
pub fn validate_broker(broker: &Broker) -> Result<(), RegistryError> {
    let valid_id = broker.id.len() >= 2
        && broker.id.len() <= 64
        && broker
            .id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_');
    if !valid_id {
        return Err(RegistryError::Validation {
            id: broker.id.clone(),
            reason: "id must be 2..=64 chars of lowercase ascii, digits, '-' or '_'".into(),
        });
    }
    if broker.name.trim().is_empty() {
        return Err(RegistryError::Validation {
            id: broker.id.clone(),
            reason: "name cannot be empty".into(),
        });
    }
    if !broker.domain.contains('.') {
        return Err(RegistryError::Validation {
            id: broker.id.clone(),
            reason: format!("invalid domain `{}`", broker.domain),
        });
    }
    if broker.channels.is_empty() {
        return Err(RegistryError::Validation {
            id: broker.id.clone(),
            reason: "at least one channel (email or web_form) is required".into(),
        });
    }
    for ch in &broker.channels {
        match ch {
            BrokerChannel::Email { address } if !address.contains('@') => {
                return Err(RegistryError::Validation {
                    id: broker.id.clone(),
                    reason: format!("invalid channel email `{address}`"),
                });
            }
            BrokerChannel::WebForm { url, .. }
                if !(url.starts_with("https://") || url.starts_with("http://")) =>
            {
                return Err(RegistryError::Validation {
                    id: broker.id.clone(),
                    reason: format!("invalid channel url `{url}`"),
                });
            }
            _ => {}
        }
    }
    if broker.required_fields.initial.is_empty() {
        return Err(RegistryError::Validation {
            id: broker.id.clone(),
            reason: "required_fields.initial cannot be empty".into(),
        });
    }
    if broker.expected_sla_days == 0 || broker.expected_sla_days > 120 {
        return Err(RegistryError::Validation {
            id: broker.id.clone(),
            reason: "expected_sla_days must be in 1..=120".into(),
        });
    }
    Ok(())
}

/// Recursively load and validate all `.yaml` / `.yml` broker definitions from `dir`.
pub fn load_brokers_from_dir(dir: &Path) -> Result<Vec<Broker>, RegistryError> {
    let mut brokers = Vec::new();
    let mut seen_ids = HashSet::new();

    for entry in WalkDir::new(dir)
        .follow_links(false)
        .into_iter()
        .filter_map(Result::ok)
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase());
        if !matches!(ext.as_deref(), Some("yaml" | "yml")) {
            continue;
        }

        let content = fs::read_to_string(path).map_err(|source| RegistryError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let broker: Broker =
            serde_yaml::from_str(&content).map_err(|source| RegistryError::Yaml {
                path: path.to_path_buf(),
                source,
            })?;
        validate_broker(&broker)?;
        if !seen_ids.insert(broker.id.clone()) {
            return Err(RegistryError::DuplicateId(broker.id));
        }
        brokers.push(broker);
    }

    brokers.sort_by(|a, b| a.tier.cmp(&b.tier).then_with(|| a.name.cmp(&b.name)));
    Ok(brokers)
}

/// Import brokers from a California CPPA Data Broker Registry CSV export.
///
/// The CPPA CSV column headers vary slightly year-to-year, so this importer matches common
/// column names case-insensitively (e.g., "Data Broker Name", "Email Address", "Website URL",
/// "How a consumer may opt out..."). Imported entries default to Tier 2 with minimal initial PII.
pub fn import_ca_cppa_csv(path: &Path) -> Result<Vec<Broker>, RegistryError> {
    let content = fs::read_to_string(path).map_err(|source| RegistryError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    import_ca_cppa_csv_str(&content)
}

pub fn import_ca_cppa_csv_str(csv_text: &str) -> Result<Vec<Broker>, RegistryError> {
    let mut reader = csv::ReaderBuilder::new()
        .flexible(true)
        .trim(csv::Trim::All)
        .from_reader(csv_text.as_bytes());

    let headers: Vec<String> = reader
        .headers()?
        .iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .collect();

    let find_col = |needles: &[&str]| -> Option<usize> {
        headers
            .iter()
            .position(|h| needles.iter().any(|n| h.contains(n)))
    };

    let name_idx = find_col(&["data broker name", "business name", "name"]);
    let email_idx = find_col(&["email"]);
    let web_idx = find_col(&["website", "url", "opt-out", "opt out"]);

    let mut dedup: BTreeMap<String, Broker> = BTreeMap::new();

    for result in reader.records() {
        let record = result?;
        let name = name_idx
            .and_then(|i| record.get(i))
            .map(str::trim)
            .unwrap_or("");
        if name.is_empty() {
            continue;
        }

        let email = email_idx
            .and_then(|i| record.get(i))
            .map(str::trim)
            .filter(|e| e.contains('@') && e.contains('.'));
        let website = web_idx
            .and_then(|i| record.get(i))
            .map(str::trim)
            .filter(|u| !u.is_empty());

        let mut channels = Vec::new();
        if let Some(addr) = email {
            channels.push(BrokerChannel::Email {
                address: addr.to_ascii_lowercase(),
            });
        }
        if let Some(url_raw) = website {
            let normalized = if url_raw.starts_with("http://") || url_raw.starts_with("https://") {
                url_raw.to_string()
            } else {
                format!("https://{url_raw}")
            };
            if normalized.contains('.') {
                channels.push(BrokerChannel::WebForm {
                    url: normalized,
                    notes: Some("Imported from California CPPA registry".into()),
                });
            }
        }
        if channels.is_empty() {
            continue;
        }

        let domain = infer_domain(email, website).unwrap_or_else(|| format!("{}.invalid", slugify(name)));
        if !domain.contains('.') {
            continue;
        }

        let id = slugify(name);
        if id.len() < 2 {
            continue;
        }

        let broker = Broker {
            id: id.clone(),
            name: name.to_string(),
            domain,
            tier: Tier::Tier2RegisteredMinimal,
            category: BrokerCategory::Other,
            channels,
            required_fields: RequiredFields {
                initial: vec![PiiField::FullName, PiiField::Email, PiiField::State],
                verification: vec![PiiField::City, PiiField::PostalCode],
            },
            verification_methods: vec![VerificationMethod::EmailLink],
            honors_non_statutory_us: true,
            expected_sla_days: 45,
            recheck_days: 180,
            sources: vec!["ca_cppa_registry".into()],
            notes: None,
        };

        if validate_broker(&broker).is_ok() {
            dedup.entry(id).or_insert(broker);
        }
    }

    Ok(dedup.into_values().collect())
}

fn infer_domain(email: Option<&str>, website: Option<&str>) -> Option<String> {
    if let Some(w) = website {
        let stripped = w
            .trim()
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .trim_start_matches("www.");
        let host = stripped.split('/').next().unwrap_or("").trim();
        if host.contains('.') && !host.contains(' ') {
            return Some(host.to_ascii_lowercase());
        }
    }
    if let Some(e) = email {
        if let Some((_, domain)) = e.split_once('@') {
            let d = domain.trim().to_ascii_lowercase();
            if d.contains('.') {
                return Some(d);
            }
        }
    }
    None
}

fn slugify(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_dash = false;
    for ch in input.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    let trimmed = out.trim_matches('-');
    trimmed.chars().take(64).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_ca_cppa_csv_with_dedup_and_minimal_pii() {
        let sample = "\
Data Broker Name,Email Address,Website URL
Acme Data Inc.,privacy@acmedata.com,https://www.acmedata.com/privacy
Acme Data Inc.,privacy@acmedata.com,https://www.acmedata.com/privacy
Beta Insights LLC,dsar@betainsights.io,betainsights.io/optout
Empty Broker,,
";
        let brokers = import_ca_cppa_csv_str(sample).unwrap();
        assert_eq!(brokers.len(), 2);
        assert_eq!(brokers[0].id, "acme-data-inc");
        assert_eq!(brokers[0].domain, "acmedata.com");
        assert_eq!(brokers[0].tier, Tier::Tier2RegisteredMinimal);
        assert_eq!(brokers[0].primary_email(), Some("privacy@acmedata.com"));
        assert_eq!(brokers[1].id, "beta-insights-llc");
        assert_eq!(
            brokers[1].primary_web_form(),
            Some("https://betainsights.io/optout")
        );
    }
}
