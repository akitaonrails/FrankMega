//! Route edge cases not covered by the phase suites: non-ASCII download filenames,
//! registration conflicts, and profile password changes.

use frank_mega::db::{invitations, sessions, shared_files, timestamp::SqliteTimestamp, users};
use topcoat::router::StatusCode;

mod common;
use common::*;

const PASSWORD: &str = "correct-horse-battery";

async fn make_user(h: &TestHarness, email: &str, role: &str) -> i64 {
    users::create_user_direct(h.state.db.pool(), email, PASSWORD, role, None)
        .await
        .expect("create user")
        .id
}

#[tokio::test]
async fn non_ascii_download_filename_is_transliterated_like_rails() {
    let h = TestHarness::new().await;
    make_user(&h, "root@example.com", "admin").await;
    let mut c = h.client("203.0.113.60");
    login(&mut c, "root@example.com", PASSWORD).await;
    let csrf = c.fetch_csrf_from("/").await;

    let name = "Ação ñ Þß Æ Øx.txt";
    let resp = c
        .post_multipart(
            "/uploads",
            None,
            &[
                ("authenticity_token", None, csrf.as_bytes()),
                ("file", Some(name), b"accented"),
                ("shared_file[max_downloads]", None, b"2"),
                ("shared_file[ttl_hours]", None, b"1"),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::FOUND);
    let file = &shared_files::list_all_with_owner(h.state.db.pool())
        .await
        .unwrap()[0];
    assert_eq!(file.original_filename, name);

    let mut anon = h.client("203.0.113.61");
    let page = anon.get(&format!("/d/{}", file.download_hash)).await;
    assert_eq!(page.status, StatusCode::OK);
    let token = extract_meta_content(&page.text(), "csrf-token").unwrap();
    let dl = anon
        .post_form(
            &format!("/d/{}/file", file.download_hash),
            &[("authenticity_token", &token)],
        )
        .await;
    assert_eq!(dl.status, StatusCode::OK);
    assert_eq!(dl.body_bytes, b"accented");
    let disposition = dl.header("content-disposition").unwrap();
    assert!(
        disposition.starts_with("attachment; filename=\"Acao n Thss AE Ox.txt\""),
        "{disposition}"
    );
    assert!(
        disposition.contains("filename*=UTF-8''A%C3%A7%C3%A3o%20%C3%B1"),
        "{disposition}"
    );
}

#[tokio::test]
async fn registration_rejects_taken_email_and_expired_invitations() {
    let h = TestHarness::new().await;
    let admin = make_user(&h, "root@example.com", "admin").await;
    let pool = h.state.db.pool();
    let live = invitations::create(pool, admin, SqliteTimestamp::now().add_hours(24))
        .await
        .unwrap();

    let mut c = h.client("203.0.113.70");
    let uri = format!("/register/{}", live.code);
    let csrf = c.fetch_csrf_from(&uri).await;
    let form = |email: &'static str| {
        vec![
            ("user[email_address]", email),
            ("user[password]", "correct-horse-battery-staple"),
            (
                "user[password_confirmation]",
                "correct-horse-battery-staple",
            ),
            ("user[terms_accepted]", "1"),
        ]
    };
    let mut taken = form("Root@Example.com");
    taken.insert(0, ("authenticity_token", &csrf));
    let resp = c.post_form(&uri, &taken).await;
    assert_eq!(resp.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(resp.text().contains("Email address has already been taken"));
    assert!(
        resp.text().contains("value=\"Root@Example.com\""),
        "keeps the typed email"
    );

    // The invitation expires between page load and submit.
    sqlx::query("UPDATE invitations SET expires_at = ? WHERE id = ?")
        .bind(SqliteTimestamp::now().add_hours(-1).format_sqlite())
        .bind(live.id)
        .execute(pool)
        .await
        .unwrap();
    let mut fresh = form("fresh@example.com");
    fresh.insert(0, ("authenticity_token", &csrf));
    let resp = c.post_form(&uri, &fresh).await;
    assert_eq!(resp.status, StatusCode::FOUND);
    assert_eq!(resp.location(), Some("/session/new"));
    assert!(
        users::find_by_email(pool, "fresh@example.com")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn profile_password_change_validates_and_revokes_other_sessions() {
    let h = TestHarness::new().await;
    let id = make_user(&h, "member@example.com", "user").await;
    let mut other = h.client("203.0.113.80");
    login(&mut other, "member@example.com", PASSWORD).await;
    let mut c = h.client("203.0.113.81");
    login(&mut c, "member@example.com", PASSWORD).await;
    let csrf = c.fetch_csrf_from("/profile").await;
    let patch = |current: &'static str, new: &'static str, confirm: &'static str| {
        vec![
            ("_method", "patch"),
            ("current_password", current),
            ("user[password]", new),
            ("user[password_confirmation]", confirm),
        ]
    };

    for (fields, needle) in [
        (patch("wrong-password", "", ""), "current password"),
        (
            patch(PASSWORD, "brand-new-password-1", "brand-new-password-2"),
            "match",
        ),
        (patch(PASSWORD, "short", "short"), "too short"),
    ] {
        let mut fields = fields;
        fields.insert(0, ("authenticity_token", &csrf));
        let resp = c.post_form("/profile", &fields).await;
        assert_eq!(resp.status, StatusCode::UNPROCESSABLE_ENTITY, "{needle}");
        assert!(resp.text().to_lowercase().contains(needle), "{needle}");
    }
    assert_eq!(
        sessions::list_for_user(h.state.db.pool(), id)
            .await
            .unwrap()
            .len(),
        2
    );

    let mut ok = patch(PASSWORD, "brand-new-password-1", "brand-new-password-1");
    ok.insert(0, ("authenticity_token", &csrf));
    let resp = c.post_form("/profile", &ok).await;
    assert_eq!(resp.location(), Some("/profile"));
    assert!(c.get("/profile").await.text().contains("Profile updated"));
    assert_eq!(
        sessions::list_for_user(h.state.db.pool(), id)
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(other.get("/").await.location(), Some("/session/new"));
    let user = users::find_by_id(h.state.db.pool(), id)
        .await
        .unwrap()
        .unwrap();
    assert!(user.authenticate("brand-new-password-1"));
}
