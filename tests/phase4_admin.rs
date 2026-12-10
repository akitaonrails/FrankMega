//! Phase 4: admin namespace (users, invitations, shared files, allowed MIME types).

use frank_mega::{
    db::{allowed_mime_types, invitations, sessions, shared_files, users},
    services::notifications::NotificationEvent,
};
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

async fn admin_client<'a>(h: &'a TestHarness, ip: &str) -> (TestClient<'a>, String) {
    let mut c = h.client(ip);
    login(&mut c, "root@example.com", PASSWORD).await;
    let csrf = c.fetch_csrf_from("/admin").await;
    (c, csrf)
}

#[tokio::test]
async fn admin_area_requires_admin_role() {
    let h = TestHarness::new().await;
    make_user(&h, "root@example.com", "admin").await;
    make_user(&h, "member@example.com", "user").await;

    let resp = h.client("203.0.113.1").get("/admin/users").await;
    assert_eq!(resp.status, StatusCode::FOUND);
    assert_eq!(resp.location(), Some("/session/new"));

    let mut member = h.client("203.0.113.2");
    login(&mut member, "member@example.com", PASSWORD).await;
    for uri in [
        "/admin",
        "/admin/users",
        "/admin/invitations",
        "/admin/shared_files",
        "/admin/allowed_mime_types/new",
    ] {
        let resp = member.get(uri).await;
        assert_eq!(resp.status, StatusCode::FOUND, "{uri}");
        assert_eq!(resp.location(), Some("/"), "{uri}");
    }
    // (`uploads/new` only renders `flash[:notice]`, so the "Not authorized." alert is not shown.)

    let csrf = member.fetch_csrf_from("/").await;
    let resp = member
        .post_form("/admin/users/1/ban", &[("authenticity_token", &csrf)])
        .await;
    assert_eq!(resp.location(), Some("/"));
    let root = users::find_by_email(h.state.db.pool(), "root@example.com")
        .await
        .unwrap()
        .unwrap();
    assert!(!root.banned);
}

#[tokio::test]
async fn admin_users_index_show_edit_update() {
    let h = TestHarness::new().await;
    let root = make_user(&h, "root@example.com", "admin").await;
    let member = make_user(&h, "member@example.com", "user").await;
    make_user(&h, "taken@example.com", "user").await;
    let (mut c, csrf) = admin_client(&h, "203.0.113.10").await;

    let index = c.get("/admin/users").await;
    assert_eq!(index.status, StatusCode::OK);
    let html = index.text();
    assert!(html.contains("member@example.com") && html.contains("0 files / 0 Bytes"));
    assert!(html.contains("border-primary text-primary"), "active tab");
    assert_eq!(c.get("/admin").await.status, StatusCode::OK);

    let show = c.get(&format!("/admin/users/{member}")).await.text();
    assert!(show.contains("member@example.com") && show.contains("5 GB"));
    assert_eq!(
        c.get("/admin/users/999999").await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        c.get("/admin/users/new").await.status,
        StatusCode::NOT_FOUND
    );

    let edit = c.get(&format!("/admin/users/{member}/edit")).await.text();
    assert!(edit.contains("name=\"_method\" value=\"patch\""));
    assert!(edit.contains("placeholder=\"5.0 (system default)\""));

    let uri = format!("/admin/users/{member}");
    let resp = c
        .post_form(
            &uri,
            &[
                ("_method", "patch"),
                ("authenticity_token", &csrf),
                ("user[email_address]", "  New@Example.com "),
                ("user[role]", "user"),
                ("user[disk_quota_gb]", "1.5"),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::FOUND);
    assert_eq!(resp.location(), Some(uri.as_str()));
    let updated = users::find_by_id(h.state.db.pool(), member)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(updated.email_address, "new@example.com");
    assert_eq!(updated.disk_quota_bytes, Some(1_610_612_736));
    let show = c.get(&uri).await.text();
    assert!(show.contains("User updated.") && show.contains("(custom)"));
    assert!(
        c.get(&format!("{uri}/edit"))
            .await
            .text()
            .contains("value=\"1.5\"")
    );

    for (email, msg) in [
        ("", "Email address can&#39;t be blank"),
        ("not-an-email", "Email address is invalid"),
        ("taken@example.com", "Email address has already been taken"),
    ] {
        let resp = c
            .post_form(
                &uri,
                &[
                    ("_method", "patch"),
                    ("authenticity_token", &csrf),
                    ("user[email_address]", email),
                    ("user[role]", "user"),
                    ("user[disk_quota_gb]", ""),
                ],
            )
            .await;
        assert_eq!(resp.status, StatusCode::UNPROCESSABLE_ENTITY, "{email}");
        let text = resp.text();
        assert!(
            text.contains(msg) || text.contains(&msg.replace("&#39;", "'")),
            "{email}: {msg}"
        );
    }

    // The only admin cannot demote themselves.
    let root_uri = format!("/admin/users/{root}");
    let resp = c
        .post_form(
            &root_uri,
            &[
                ("_method", "patch"),
                ("authenticity_token", &csrf),
                ("user[email_address]", "root@example.com"),
                ("user[role]", "user"),
            ],
        )
        .await;
    assert_eq!(resp.location(), Some(root_uri.as_str()));
    assert!(
        c.get(&root_uri)
            .await
            .text()
            .contains("Cannot remove admin role from the last admin.")
    );

    // Blank quota resets to the system default.
    c.post_form(
        &uri,
        &[
            ("_method", "patch"),
            ("authenticity_token", &csrf),
            ("user[email_address]", "new@example.com"),
            ("user[role]", "user"),
            ("user[disk_quota_gb]", ""),
        ],
    )
    .await;
    let updated = users::find_by_id(h.state.db.pool(), member)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(updated.disk_quota_bytes, None);
}

#[tokio::test]
async fn admin_ban_unban_reset_password_and_destroy() {
    let h = TestHarness::new().await;
    let root = make_user(&h, "root@example.com", "admin").await;
    let member = make_user(&h, "member@example.com", "user").await;
    let mut member_client = h.client("203.0.113.21");
    login(&mut member_client, "member@example.com", PASSWORD).await;
    let mut rx = h.state.notifications.subscribe();

    let (mut c, csrf) = admin_client(&h, "203.0.113.20").await;
    let uri = format!("/admin/users/{member}");
    let tok = [("authenticity_token", csrf.as_str())];

    let resp = c.post_form(&format!("{uri}/ban"), &tok).await;
    assert_eq!(resp.location(), Some(uri.as_str()));
    assert!(
        users::find_by_id(h.state.db.pool(), member)
            .await
            .unwrap()
            .unwrap()
            .banned
    );
    assert!(
        sessions::list_for_user(h.state.db.pool(), member)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        rx.try_recv().unwrap(),
        NotificationEvent::UserDisconnected { user_id: member }
    );
    assert_eq!(
        member_client.get("/").await.location(),
        Some("/session/new")
    );
    let page = c.get(&uri).await.text();
    assert!(page.contains("User banned.") && page.contains("/unban"));

    c.post_form(&format!("{uri}/unban"), &tok).await;
    assert!(
        !users::find_by_id(h.state.db.pool(), member)
            .await
            .unwrap()
            .unwrap()
            .banned
    );

    // Last admin cannot be banned or deleted.
    let root_uri = format!("/admin/users/{root}");
    c.post_form(&format!("{root_uri}/ban"), &tok).await;
    assert!(
        c.get(&root_uri)
            .await
            .text()
            .contains("Cannot ban the last admin.")
    );
    let resp = c.delete_with_csrf(&root_uri, &csrf).await;
    assert_eq!(resp.location(), Some(root_uri.as_str()));
    assert!(
        c.get(&root_uri)
            .await
            .text()
            .contains("Cannot delete the last admin.")
    );

    // Reset password shows a one-time temporary password and revokes sessions.
    login(&mut member_client, "member@example.com", PASSWORD).await;
    c.post_form(&format!("{uri}/reset_password"), &tok).await;
    let page = c.get(&uri).await.text();
    let marker = "select-all\">";
    let start = page.find(marker).expect("temp password shown") + marker.len();
    let temp: String = page[start..]
        .trim_start()
        .chars()
        .take_while(char::is_ascii_hexdigit)
        .collect();
    assert_eq!(temp.len(), 16);
    assert!(!c.get(&uri).await.text().contains(&temp), "shown only once");
    assert!(
        sessions::list_for_user(h.state.db.pool(), member)
            .await
            .unwrap()
            .is_empty()
    );
    let mut fresh = h.client("203.0.113.22");
    login(&mut fresh, "member@example.com", &temp).await;

    // Destroy cascades the user's files.
    let csrf_m = fresh.fetch_csrf_from("/").await;
    let resp = fresh
        .post_multipart(
            "/uploads",
            None,
            &[
                ("authenticity_token", None, csrf_m.as_bytes()),
                ("file", Some("a.txt"), b"hello"),
                ("shared_file[max_downloads]", None, b"5"),
                ("shared_file[ttl_hours]", None, b"1"),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::FOUND);
    let resp = c.delete_with_csrf(&uri, &csrf).await;
    assert_eq!(resp.location(), Some("/admin/users"));
    assert!(
        users::find_by_id(h.state.db.pool(), member)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        shared_files::list_all_with_owner(h.state.db.pool())
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        c.delete_with_csrf(&uri, &csrf).await.status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn admin_invitations_create_list_revoke() {
    let h = TestHarness::new().await;
    make_user(&h, "root@example.com", "admin").await;
    let (mut c, csrf) = admin_client(&h, "203.0.113.30").await;

    assert!(
        c.get("/admin/invitations/new")
            .await
            .text()
            .contains("type=\"datetime-local\"")
    );
    let resp = c
        .post_form(
            "/admin/invitations",
            &[
                ("authenticity_token", &csrf),
                ("invitation[expires_at]", "2099-01-02T03:04"),
            ],
        )
        .await;
    assert_eq!(resp.location(), Some("/admin/invitations"));
    let list = invitations::list_all_with_used_by(h.state.db.pool())
        .await
        .unwrap();
    assert_eq!(list.len(), 1);
    assert!(
        list[0]
            .expires_at
            .format_sqlite()
            .starts_with("2099-01-02 03:04:00")
    );
    let page = c.get("/admin/invitations").await.text();
    assert!(page.contains("Invitation created!"));
    assert!(page.contains(&format!(
        "https://mega.akitando.io/register/{}",
        list[0].code
    )));
    assert!(page.contains("pending") && page.contains("Revoke"));

    let resp = c
        .post_form(
            "/admin/invitations",
            &[
                ("authenticity_token", &csrf),
                ("invitation[expires_at]", ""),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::UNPROCESSABLE_ENTITY);

    let uri = format!("/admin/invitations/{}", list[0].id);
    let resp = c.delete_with_csrf(&uri, &csrf).await;
    assert_eq!(resp.location(), Some("/admin/invitations"));
    assert!(
        c.get("/admin/invitations")
            .await
            .text()
            .contains("Invitation revoked.")
    );
    assert_eq!(
        c.delete_with_csrf(&uri, &csrf).await.status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn admin_shared_files_and_mime_types() {
    let h = TestHarness::new().await;
    make_user(&h, "root@example.com", "admin").await;
    let (mut c, csrf) = admin_client(&h, "203.0.113.40").await;

    let resp = c
        .post_multipart(
            "/uploads",
            None,
            &[
                ("authenticity_token", None, csrf.as_bytes()),
                ("file", Some("report.txt"), b"quarterly numbers"),
                ("shared_file[max_downloads]", None, b"5"),
                ("shared_file[ttl_hours]", None, b"1"),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::FOUND);
    let file = &shared_files::list_all_with_owner(h.state.db.pool())
        .await
        .unwrap()[0];

    let index = c.get("/admin/shared_files").await.text();
    assert!(index.contains("report.txt") && index.contains("root@example.com"));
    let show = c
        .get(&format!("/admin/shared_files/{}", file.id))
        .await
        .text();
    assert!(show.contains(&file.download_hash) && show.contains("text/plain"));
    let resp = c
        .delete_with_csrf(&format!("/admin/shared_files/{}", file.id), &csrf)
        .await;
    assert_eq!(resp.location(), Some("/admin/shared_files"));
    assert!(
        c.get("/admin/shared_files")
            .await
            .text()
            .contains("File deleted.")
    );
    assert_eq!(
        c.get(&format!("/admin/shared_files/{}", file.id))
            .await
            .status,
        StatusCode::NOT_FOUND
    );

    // MIME types.
    let resp = c
        .post_form(
            "/admin/allowed_mime_types",
            &[
                ("authenticity_token", &csrf),
                ("allowed_mime_type[mime_type]", " text/x-custom "),
                ("allowed_mime_type[description]", "Custom"),
                ("allowed_mime_type[enabled]", "0"),
            ],
        )
        .await;
    assert_eq!(resp.location(), Some("/admin/allowed_mime_types"));
    let all = allowed_mime_types::list_all(h.state.db.pool())
        .await
        .unwrap();
    let custom = all.iter().find(|m| m.mime_type == "text/x-custom").unwrap();
    assert!(!custom.enabled);
    let page = c.get("/admin/allowed_mime_types").await.text();
    assert!(page.contains("MIME type added.") && page.contains("text/x-custom"));

    for (value, msg) in [
        ("text/x-custom", "Mime type has already been taken"),
        ("  ", "Mime type can&#39;t be blank"),
    ] {
        let resp = c
            .post_form(
                "/admin/allowed_mime_types",
                &[
                    ("authenticity_token", &csrf),
                    ("allowed_mime_type[mime_type]", value),
                    ("allowed_mime_type[enabled]", "1"),
                ],
            )
            .await;
        assert_eq!(resp.status, StatusCode::UNPROCESSABLE_ENTITY);
        let text = resp.text();
        assert!(
            text.contains(msg) || text.contains(&msg.replace("&#39;", "'")),
            "{msg}"
        );
    }

    let uri = format!("/admin/allowed_mime_types/{}", custom.id);
    assert_eq!(
        c.delete_with_csrf(&uri, &csrf).await.location(),
        Some("/admin/allowed_mime_types")
    );
    assert_eq!(
        c.delete_with_csrf(&uri, &csrf).await.status,
        StatusCode::NOT_FOUND
    );

    // `only:` routes do not exist -> catch-all plain 404.
    let resp = c.get("/admin/invitations/1").await;
    assert_eq!(resp.status, StatusCode::NOT_FOUND);
    assert_eq!(resp.text(), "Not Found");
}

#[tokio::test]
async fn unrouted_methods_fall_back_like_rails() {
    let h = TestHarness::new().await;
    make_user(&h, "root@example.com", "admin").await;

    // Known path, unrouted method: the catch-all (login redirect when logged out).
    let resp = h.client("203.0.113.50").get("/uploads/chunked/start").await;
    assert_eq!(resp.location(), Some("/session/new"));

    let (mut c, _) = admin_client(&h, "203.0.113.51").await;
    for uri in [
        "/uploads/chunked/start",
        "/webauthn/credentials/1",
        "/admin/invitations/1",
    ] {
        let resp = c.get(uri).await;
        assert_eq!(resp.status, StatusCode::NOT_FOUND, "{uri}");
        assert_eq!(resp.text(), "Not Found", "{uri}");
    }

    let robots = c.get("/robots.txt").await;
    assert_eq!(robots.status, StatusCode::OK);
    assert!(robots.text().contains("robotstxt.org"));

    // Declared-but-unimplemented actions render the 404 page.
    for uri in [
        "/session",
        "/session/edit",
        "/passwords",
        "/passwords/abc",
        "/admin/users/new",
    ] {
        let resp = c.get(uri).await;
        assert_eq!(resp.status, StatusCode::NOT_FOUND, "{uri}");
        assert_eq!(
            resp.header("content-type"),
            Some("text/html; charset=utf-8"),
            "{uri}"
        );
    }
}
