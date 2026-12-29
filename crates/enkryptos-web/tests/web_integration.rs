use chrono::Utc;
use enkryptos_core::{
    Address, Broker, BrokerCategory, BrokerChannel, Jurisdiction, MailboxConfig, PiiField, Profile,
    RequestStatus, RequiredFields, Tier, VerificationMethod,
};
use enkryptos_vault::{ReceivedReply, Vault};
use enkryptos_web::{AppState, WebConfig, build_router};
use reqwest::{Client, StatusCode, redirect::Policy};
use std::net::SocketAddr;
use tempfile::tempdir;
use tokio::net::TcpListener;
use uuid::Uuid;

fn extract_csrf(html: &str) -> String {
    let needle = "name=\"csrf_token\" value=\"";
    let start = html.find(needle).expect("csrf_token hidden input present") + needle.len();
    let end = html[start..].find('"').expect("closing quote");
    html[start..start + end].to_string()
}

fn extract_cookie_pair(set_cookie: &str) -> String {
    set_cookie.split(';').next().unwrap().trim().to_string()
}

#[tokio::test]
async fn web_dashboard_end_to_end_security_and_workflows() {
    let dir = tempdir().unwrap();
    let vault_path = dir.path().join("vault.db");
    let passphrase = "family-master-passphrase";

    // Seed an encrypted v4 vault with a NY adult profile, Tier 1 web-form broker, and inbox reply
    // containing both a safe https:// link and an unsafe javascript: link.
    let (profile_id, ref_code) = {
        let mut vault = Vault::init(&vault_path, passphrase).unwrap();
        let mailbox =
            MailboxConfig::gmail_app_password("Family Gmail", "family@gmail.com", "pw", 20);
        vault.upsert_mailbox(&mailbox).unwrap();

        let profile = Profile {
            id: Uuid::new_v4(),
            full_name: "Sam Newyorker".into(),
            aliases: vec![],
            emails: vec!["sam.privacy@gmail.com".into()],
            phones: vec!["212-555-0199".into()],
            addresses: vec![Address {
                street: Some("742 Secret Street".into()),
                city: "Brooklyn".into(),
                state: "NY".into(),
                postal_code: "11201".into(),
                country: "US".into(),
                is_current: true,
            }],
            jurisdiction: Jurisdiction::UsNewYork,
            is_minor: false,
            default_mailbox_id: Some(mailbox.id),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        vault.upsert_profile(&profile).unwrap();

        let broker = Broker {
            id: "beenverified".into(),
            name: "BeenVerified".into(),
            domain: "beenverified.com".into(),
            tier: Tier::Tier1PeopleSearch,
            category: BrokerCategory::PeopleSearch,
            channels: vec![BrokerChannel::WebForm {
                url: "https://www.beenverified.com/app/optout/search".into(),
                notes: Some("Search profile and confirm via email.".into()),
            }],
            required_fields: RequiredFields {
                initial: vec![PiiField::FullName, PiiField::State, PiiField::Email],
                verification: vec![],
            },
            verification_methods: vec![VerificationMethod::Captcha, VerificationMethod::EmailLink],
            honors_non_statutory_us: true,
            expected_sla_days: 14,
            recheck_days: 90,
            sources: vec!["starter".into()],
            notes: None,
        };
        vault.upsert_brokers(&[broker]).unwrap();
        vault
            .queue_requests_for_tier(profile.id, Tier::Tier1PeopleSearch)
            .unwrap();
        let reqs = vault.list_requests(Some(profile.id), None).unwrap();
        let req = &reqs[0];

        let reply = ReceivedReply {
            id: Uuid::new_v4(),
            mailbox_id: mailbox.id,
            imap_uid: 1,
            message_id: Some("<r1@beenverified.com>".into()),
            in_reply_to: None,
            from_address: "privacy@beenverified.com".into(),
            to_address: Some("family+enk-beenverified@gmail.com".into()),
            subject: "Confirm your opt-out".into(),
            body_text: "Click to confirm: <script>alert(1)</script>".into(),
            raw_eml: "raw".into(),
            matched_request_id: Some(req.id),
            matched_reference_code: Some(req.reference_code.clone()),
            matched_broker_id: Some("beenverified".into()),
            classification: "verification_needed".into(),
            confidence: 0.93,
            classifier_name: "rule_based_v1".into(),
            extracted_links: vec![
                "javascript:alert(1)".into(),
                "https://www.beenverified.com/confirm?tok=abc".into(),
            ],
            summary: "Verification link received".into(),
            received_at: Utc::now(),
            processed_at: Utc::now(),
        };
        vault.record_received_reply(&reply, None).unwrap();

        (profile.id, req.reference_code.clone())
    };

    // Start router on ephemeral loopback port.
    let cfg = WebConfig {
        vault_path: vault_path.clone(),
        bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        starter_brokers_dir: None,
        session_timeout_secs: 1800,
        secure_cookies: false,
        llm_config: None,
        scheduler: None,
    };
    let app = build_router(AppState::new(cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let client = Client::builder().redirect(Policy::none()).build().unwrap();

    // 1. /health reports locked: true and includes hardened security headers.
    let health_resp = client.get(format!("{base}/health")).send().await.unwrap();
    assert_eq!(health_resp.status(), StatusCode::OK);
    let headers = health_resp.headers();
    assert!(headers.get("content-security-policy").is_some());
    assert_eq!(headers.get("x-frame-options").unwrap(), "DENY");
    assert_eq!(headers.get("x-content-type-options").unwrap(), "nosniff");
    assert_eq!(headers.get("referrer-policy").unwrap(), "no-referrer");
    assert_eq!(
        headers.get("cross-origin-resource-policy").unwrap(),
        "same-origin"
    );
    let health_body = health_resp.text().await.unwrap();
    assert!(health_body.contains("\"locked\":true"));

    // 2. Unauthenticated GET / redirects 303 to /unlock.
    let unauth = client.get(format!("{base}/")).send().await.unwrap();
    assert_eq!(unauth.status(), StatusCode::SEE_OTHER);
    assert_eq!(unauth.headers().get("location").unwrap(), "/unlock");

    // 3. Fetch Metadata rejects cross-site POST /unlock with 403 before auth.
    let cross_site = client
        .post(format!("{base}/unlock"))
        .header("sec-fetch-site", "cross-site")
        .form(&[("passphrase", passphrase)])
        .send()
        .await
        .unwrap();
    assert_eq!(cross_site.status(), StatusCode::FORBIDDEN);

    // 4. Wrong passphrase returns 401.
    let bad_pw = client
        .post(format!("{base}/unlock"))
        .form(&[("passphrase", "wrong-passphrase-123")])
        .send()
        .await
        .unwrap();
    assert_eq!(bad_pw.status(), StatusCode::UNAUTHORIZED);

    // 5. Correct passphrase unlocks, sets HttpOnly; SameSite=Lax cookie, and /health shows locked:false.
    let unlock = client
        .post(format!("{base}/unlock"))
        .form(&[("passphrase", passphrase)])
        .send()
        .await
        .unwrap();
    assert_eq!(unlock.status(), StatusCode::SEE_OTHER);
    assert_eq!(unlock.headers().get("location").unwrap(), "/");
    let set_cookie = unlock
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Lax"));
    let cookie = extract_cookie_pair(&set_cookie);

    let health_after = client.get(format!("{base}/health")).send().await.unwrap();
    assert!(health_after.text().await.unwrap().contains("\"locked\":false"));

    // 6. Verify all authenticated pages return 200 OK with Cache-Control: no-store.
    let mut csrf = String::new();
    for route in ["/", "/queue", "/inbox", "/requests", "/checklist", "/audit"] {
        let resp = client
            .get(format!("{base}{route}"))
            .header("cookie", &cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "route {route} failed");
        assert_eq!(
            resp.headers().get("cache-control").unwrap(),
            "no-store",
            "route {route} missing no-store"
        );
        let body = resp.text().await.unwrap();
        if route == "/" {
            csrf = extract_csrf(&body);
        }
        if route == "/queue" {
            // Minimal PII copy buttons present; non-required street address & phone MUST be absent!
            assert!(body.contains("command=\"--copy\""));
            assert!(body.contains("Sam Newyorker"));
            assert!(body.contains("sam.privacy@gmail.com"));
            assert!(!body.contains("742 Secret Street"));
            assert!(!body.contains("212-555-0199"));
        }
        if route == "/inbox" {
            // Unsafe javascript: URL filtered out; safe https:// link rendered (HTML-escaped); script tag escaped.
            assert!(!body.contains("javascript:"));
            assert!(body.contains("href=\"https:&#x2f;&#x2f;www.beenverified.com&#x2f;confirm?tok=abc\""));
            assert!(!body.contains("<script>alert(1)</script>"));
            assert!(body.contains("&lt;script&gt;alert(1)&lt;&#x2f;script&gt;"));
        }
    }

    // 7. POST /queue/{ref}/submitted rejects invalid CSRF (403) and accepts valid CSRF (303).
    let bad_csrf = client
        .post(format!("{base}/queue/{ref_code}/submitted"))
        .header("cookie", &cookie)
        .form(&[("csrf_token", "invalid-token")])
        .send()
        .await
        .unwrap();
    assert_eq!(bad_csrf.status(), StatusCode::FORBIDDEN);

    let ok_submit = client
        .post(format!("{base}/queue/{ref_code}/submitted"))
        .header("cookie", &cookie)
        .form(&[
            ("csrf_token", csrf.as_str()),
            ("note", "submitted via test"),
            ("return_to", "/queue"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(ok_submit.status(), StatusCode::SEE_OTHER);

    // 8. POST /checklist/toggle persists completion in SQLCipher v4.
    let toggle_resp = client
        .post(format!("{base}/checklist/toggle"))
        .header("cookie", &cookie)
        .form(&[
            ("csrf_token", csrf.as_str()),
            ("profile_id", &profile_id.to_string()),
            ("item_id", "optoutprescreen"),
            ("completed", "true"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(toggle_resp.status(), StatusCode::SEE_OTHER);

    {
        let reopened = Vault::open(&vault_path, passphrase).unwrap();
        let req = reopened
            .find_request_by_reference(&ref_code)
            .unwrap()
            .unwrap();
        assert_eq!(req.status, RequestStatus::Sent);
        assert_eq!(req.attempt_count, 1);
        let done = reopened.list_checklist_completions(profile_id).unwrap();
        assert!(done.contains_key("optoutprescreen"));
    }

    // 9. POST /lock returns Clear-Site-Data, locks vault, and blocks subsequent GET /.
    let lock_resp = client
        .post(format!("{base}/lock"))
        .header("cookie", &cookie)
        .form(&[("csrf_token", csrf.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(lock_resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        lock_resp.headers().get("clear-site-data").unwrap(),
        "\"cookies\", \"storage\", \"cache\""
    );

    let after_lock = client
        .get(format!("{base}/"))
        .header("cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(after_lock.status(), StatusCode::SEE_OTHER);
    assert_eq!(after_lock.headers().get("location").unwrap(), "/unlock");
}
