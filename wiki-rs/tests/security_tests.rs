#![forbid(unsafe_code)]

//! Security regression tests covering XSS, CSRF, RBAC, oversized input,
//! MIME spoofing, optimistic locking (409), and Redis outage degradation.

use axum::http::{header, HeaderMap, HeaderValue, Method};
use oplot_wiki::cache_redis::RedisCache;
use oplot_wiki::domain::markdown::render_safe_markdown;
use oplot_wiki::domain::types::{Role, Slug};
use oplot_wiki::security::csrf::verify_csrf;
use oplot_wiki::security::rate_limit::{RateBucket, RateLimiter};
use oplot_wiki::security::upload::validate_upload;

#[test]
fn xss_script_javascript_and_event_handlers_are_stripped() {
    let payloads = [
        "<script>alert('xss')</script>",
        "<img src=x onerror=fetch('https://evil.test')>",
        "[click](javascript:alert(1))",
        "<svg onload=alert(1)>",
        "<iframe src='https://evil.test'></iframe>",
    ];
    for payload in payloads {
        let out = render_safe_markdown(payload).html.to_ascii_lowercase();
        assert!(!out.contains("<script"), "script tag leaked for {payload}");
        assert!(!out.contains("onerror="), "onerror leaked for {payload}");
        assert!(!out.contains("onload="), "onload leaked for {payload}");
        assert!(!out.contains("javascript:"), "javascript scheme leaked for {payload}");
        assert!(!out.contains("<iframe"), "iframe leaked for {payload}");
    }
}

#[test]
fn csrf_blocks_cross_origin_and_missing_token_on_mutations() {
    let mut headers = HeaderMap::new();
    headers.insert(header::ORIGIN, HeaderValue::from_static("https://attacker.test"));
    headers.insert("x-csrf-token", HeaderValue::from_static("session-token-abc"));

    assert!(verify_csrf(&Method::POST, &headers, "https://wiki.internal", "session-token-abc").is_err());

    headers.insert(header::ORIGIN, HeaderValue::from_static("https://wiki.internal"));
    headers.remove("x-csrf-token");
    assert!(verify_csrf(&Method::PATCH, &headers, "https://wiki.internal", "session-token-abc").is_err());

    headers.insert("x-csrf-token", HeaderValue::from_static("session-token-abc"));
    assert!(verify_csrf(&Method::DELETE, &headers, "https://wiki.internal", "session-token-abc").is_ok());
    // Safe GET requests pass without token
    headers.remove("x-csrf-token");
    assert!(verify_csrf(&Method::GET, &headers, "https://wiki.internal", "session-token-abc").is_ok());
}

#[test]
fn rbac_and_slug_validation_deny_by_default() {
    assert!(!Role::Reader.can_edit());
    assert!(!Role::Reader.is_admin());
    assert!(Role::Editor.can_edit());
    assert!(!Role::Editor.is_admin());
    assert!(Role::Admin.is_admin());

    assert!(Slug::parse("../admin").is_err());
    assert!(Slug::parse("foo; DROP TABLE pages;--").is_err());
    assert!(Slug::parse("wiki:v1:session:abc").is_err());
    assert!(Slug::parse(&"a".repeat(181)).is_err());
    assert!(Slug::parse("architecture/storage-boundaries").is_ok());
}

#[test]
fn upload_rejects_oversized_and_spoofed_mime_files() {
    let oversized = vec![0x41u8; 2048];
    assert!(validate_upload(&oversized, "note.txt", 1024).is_err());

    let elf_as_png = [0x7F, b'E', b'L', b'F', 0x02, 0x01, 0x01, 0x00];
    assert!(validate_upload(&elf_as_png, "avatar.png", 1024).is_err());

    let html_as_txt = b"<!DOCTYPE html><script>alert(1)</script>";
    assert!(validate_upload(html_as_txt, "readme.txt", 1024).is_err());

    let real_png = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00];
    let ok = validate_upload(&real_png, "../../evil/name.png", 1024).expect("valid png");
    assert_eq!(ok.detected_mime, "image/png");
    assert_eq!(ok.safe_display_name, "name.png");
}

#[tokio::test]
async fn redis_outage_degrades_reads_without_errors_and_keeps_login_protected() {
    let redis = RedisCache::disconnected();
    assert!(!redis.is_available());

    let limiter = RateLimiter::new(redis, 2, 10, 10);
    // Reads fail-open when Redis is unavailable
    assert!(limiter.check(RateBucket::Read, "user-1").await.is_ok());
    // Login uses bounded in-memory fallback limiter
    assert!(limiter.check(RateBucket::Login, "10.0.0.1").await.is_ok());
    assert!(limiter.check(RateBucket::Login, "10.0.0.1").await.is_ok());
    assert!(limiter.check(RateBucket::Login, "10.0.0.1").await.is_err());
}

#[tokio::test]
async fn optimistic_locking_conflict_test_when_db_configured() {
    let Ok(database_url) = std::env::var("DATABASE_URL") else {
        return; // Skipped unless DATABASE_URL is explicitly provided in CI
    };
    let pg = oplot_wiki::storage_pg::PgStorage::connect(&database_url)
        .await
        .expect("connect pg");
    pg.run_migrations().await.expect("migrations");

    let username = oplot_wiki::domain::types::Username::parse("locktest").expect("username");
    let hash = oplot_wiki::auth::password::hash_password("TestStrongPass!123").expect("hash");
    let user_id = match pg.find_user_by_username(&username).await.expect("lookup") {
        Some(u) => u.id,
        None => pg
            .create_user(&username, "locktest@internal.local", &hash, Role::Editor)
            .await
            .expect("create user"),
    };

    let slug = Slug::parse(&format!("test/lock-{}", uuid::Uuid::new_v4().simple())).expect("slug");
    let created = pg
        .create_page(oplot_wiki::storage_pg::pages::CreatePageInput {
            parent_id: None,
            slug,
            title: "Lock Test".to_owned(),
            body_md: "v1".to_owned(),
            section: oplot_wiki::domain::types::SectionName::parse("tests").expect("section"),
            tags: vec![],
            author_id: user_id,
            summary: "init".to_owned(),
        })
        .await
        .expect("create page");

    let _updated = pg
        .update_page(oplot_wiki::storage_pg::pages::UpdatePageInput {
            page_id: created.id,
            expected_version: 1,
            parent_id: None,
            title: "Lock Test".to_owned(),
            body_md: "v2".to_owned(),
            section: oplot_wiki::domain::types::SectionName::parse("tests").expect("section"),
            tags: vec![],
            editor_id: user_id,
            summary: "first edit".to_owned(),
        })
        .await
        .expect("first update succeeds");

    let conflict = pg
        .update_page(oplot_wiki::storage_pg::pages::UpdatePageInput {
            page_id: created.id,
            expected_version: 1, // stale version!
            parent_id: None,
            title: "Lock Test".to_owned(),
            body_md: "stale overwrite".to_owned(),
            section: oplot_wiki::domain::types::SectionName::parse("tests").expect("section"),
            tags: vec![],
            editor_id: user_id,
            summary: "stale edit".to_owned(),
        })
        .await;

    assert!(matches!(
        conflict,
        Err(oplot_wiki::error::AppError::Conflict { expected: 1, current: 2 })
    ));
}
