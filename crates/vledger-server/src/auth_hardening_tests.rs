//! Authentication hardening tests added during the VectorGuard TestAssure audit.
//!
//! Existing auth tests covered successful login and token validation only.
//! These tests pin the negative security paths: session revocation on
//! password/role/state changes, lockout enforcement, lockout counter reset,
//! and token isolation between users.

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use crate::auth::{Role, Session, UserStore};

    fn open_store() -> (TempDir, UserStore) {
        let dir = TempDir::new().unwrap();
        let store = UserStore::open(dir.path()).unwrap();
        (dir, store)
    }

    async fn login_token(store: &UserStore, username: &str, password: &str) -> String {
        store
            .authenticate(username, password)
            .expect("login must succeed")
            .token
    }

    // ══════════════════════════════════════════════════════════════════════
    // Session revocation
    // ══════════════════════════════════════════════════════════════════════

    #[tokio::test(flavor = "multi_thread")]
    async fn changing_password_invalidates_existing_sessions() {
        let (_dir, store) = open_store();
        store
            .create_user("alice", "old-password", Role::Operator, None)
            .unwrap();
        let token = login_token(&store, "alice", "old-password").await;
        assert!(
            store.validate_token(&token).await.is_ok(),
            "token must be valid before the password change"
        );

        store.set_password("alice", "new-password").unwrap();
        assert!(
            store.validate_token(&token).await.is_err(),
            "existing session must be revoked when the password changes"
        );
        assert!(
            store.authenticate("alice", "old-password").is_err(),
            "old password must no longer authenticate"
        );
        assert!(
            store.authenticate("alice", "new-password").is_ok(),
            "new password must authenticate"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn changing_role_invalidates_existing_sessions() {
        let (_dir, store) = open_store();
        store
            .create_user("bob", "password-1", Role::Operator, None)
            .unwrap();
        let token = login_token(&store, "bob", "password-1").await;

        store.set_role("bob", Role::ReadOnly).unwrap();
        assert!(
            store.validate_token(&token).await.is_err(),
            "a role change must not leave an old-privilege session alive"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn disabling_user_invalidates_existing_sessions() {
        let (_dir, store) = open_store();
        store
            .create_user("carol", "password-1", Role::Operator, None)
            .unwrap();
        let token = login_token(&store, "carol", "password-1").await;

        store.set_enabled("carol", false).unwrap();
        assert!(
            store.validate_token(&token).await.is_err(),
            "disabling a user must revoke their sessions"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn deleting_user_invalidates_existing_sessions() {
        let (_dir, store) = open_store();
        store
            .create_user("dave", "password-1", Role::Operator, None)
            .unwrap();
        let token = login_token(&store, "dave", "password-1").await;

        store.delete_user("dave").unwrap();
        assert!(
            store.validate_token(&token).await.is_err(),
            "deleting a user must revoke their sessions"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn token_identifies_only_its_own_user_and_role() {
        let (_dir, store) = open_store();
        store
            .create_user("eve", "pw-eve", Role::ReadOnly, None)
            .unwrap();
        store
            .create_user("frank", "pw-frank", Role::Admin, None)
            .unwrap();
        let eve_token = login_token(&store, "eve", "pw-eve").await;

        let session = store.validate_token(&eve_token).await.unwrap();
        assert_eq!(session.username, "eve", "token must resolve to its owner");
        assert_eq!(
            session.role,
            Role::ReadOnly,
            "token must not elevate the user's role"
        );
    }

    #[test]
    fn session_is_expired_reflects_the_deadline() {
        let base = Session {
            domain_filter: None,
            username: "u".into(),
            role: Role::ReadOnly,
            token: "t".into(),
            expires_at: std::time::SystemTime::now() - std::time::Duration::from_secs(1),
        };
        assert!(base.is_expired(), "a past deadline must report expired");

        let future = Session {
            domain_filter: None,
            expires_at: std::time::SystemTime::now() + std::time::Duration::from_secs(60),
            ..base
        };
        assert!(
            !future.is_expired(),
            "a future deadline must not report expired"
        );
    }

    // ══════════════════════════════════════════════════════════════════════
    // Brute-force lockout
    // ══════════════════════════════════════════════════════════════════════

    #[tokio::test(flavor = "multi_thread")]
    async fn five_failed_logins_lock_the_account_even_for_the_correct_password() {
        let (_dir, store) = open_store();
        store
            .create_user("grace", "correct-horse", Role::Operator, None)
            .unwrap();

        for _ in 0..5 {
            assert!(
                store.authenticate("grace", "wrong-password").is_err(),
                "wrong password must fail"
            );
        }

        let err = store
            .authenticate("grace", "correct-horse")
            .expect_err("account must be locked after 5 failed attempts");
        assert!(
            err.to_string().to_lowercase().contains("locked"),
            "lockout error must say the account is locked, got: {err}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn successful_login_resets_the_failure_counter() {
        let (_dir, store) = open_store();
        store
            .create_user("heidi", "correct-horse", Role::Operator, None)
            .unwrap();

        // 3 failures, then a success, then 3 more failures.  If the counter
        // were not reset on success the account would be locked (6 >= 5).
        for _ in 0..3 {
            let _ = store.authenticate("heidi", "wrong-password");
        }
        store
            .authenticate("heidi", "correct-horse")
            .expect("login within the threshold must succeed");
        for _ in 0..3 {
            let _ = store.authenticate("heidi", "wrong-password");
        }
        assert!(
            store.authenticate("heidi", "correct-horse").is_ok(),
            "successful login must reset the failure counter"
        );
    }
}
