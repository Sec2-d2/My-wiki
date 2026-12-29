#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::Row;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::domain::types::{Role, UserId, Username};
use crate::error::AppError;
use crate::storage_pg::PgStorage;

#[derive(Debug, Clone)]
pub struct UserRecord {
    pub id: UserId,
    pub username: String,
    pub email: String,
    pub password_hash: String,
    pub role: Role,
    pub is_active: bool,
    pub mfa_enabled: bool,
    pub mfa_secret_enc: Option<String>,
    pub mfa_recovery_hashes: Vec<String>,
    pub auth_provider: String,
    pub oidc_subject: Option<String>,
    pub failed_login_attempts: i32,
    pub locked_until: Option<chrono::DateTime<chrono::Utc>>,
    pub sessions_valid_after: chrono::DateTime<chrono::Utc>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct UserSummary {
    pub id: UserId,
    pub username: String,
    pub email: String,
    pub role: Role,
    pub is_active: bool,
    pub mfa_enabled: bool,
    pub auth_provider: String,
    pub failed_login_attempts: i32,
    pub locked_until: Option<chrono::DateTime<chrono::Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AppSettings {
    pub guest_visibility: String,
    pub require_mfa_for_admins: bool,
    pub setup_completed: bool,
    pub max_failed_logins: i32,
    pub lockout_minutes: i32,
    pub audit_retention_days: i32,
    pub siem_format: String,
}

impl PgStorage {
    pub async fn get_app_settings(&self) -> Result<AppSettings, AppError> {
        let row = sqlx::query(
            r#"
            SELECT guest_visibility, require_mfa_for_admins, setup_completed,
                   max_failed_logins, lockout_minutes, audit_retention_days, siem_format
            FROM app_settings WHERE id = 1
            "#,
        )
        .fetch_one(&self.pool)
        .await?;

        Ok(AppSettings {
            guest_visibility: row.get("guest_visibility"),
            require_mfa_for_admins: row.get("require_mfa_for_admins"),
            setup_completed: row.get("setup_completed"),
            max_failed_logins: row.get("max_failed_logins"),
            lockout_minutes: row.get("lockout_minutes"),
            audit_retention_days: row.get("audit_retention_days"),
            siem_format: row.get("siem_format"),
        })
    }

    pub async fn update_app_settings(
        &self,
        guest_visibility: &str,
        require_mfa_for_admins: bool,
        max_failed_logins: Option<i32>,
        lockout_minutes: Option<i32>,
        audit_retention_days: Option<i32>,
        siem_format: Option<&str>,
    ) -> Result<AppSettings, AppError> {
        if !matches!(guest_visibility, "closed" | "public_only") {
            return Err(AppError::Validation(
                "guest_visibility must be 'closed' or 'public_only'".to_owned(),
            ));
        }
        if let Some(fmt) = siem_format {
            if !matches!(fmt, "ecs_json" | "cef") {
                return Err(AppError::Validation(
                    "siem_format must be 'ecs_json' or 'cef'".to_owned(),
                ));
            }
        }
        let max_fail = max_failed_logins.unwrap_or(5).clamp(3, 20);
        let lock_min = lockout_minutes.unwrap_or(15).clamp(5, 1440);
        let retention = audit_retention_days.unwrap_or(365).clamp(30, 3650);
        let fmt = siem_format.unwrap_or("ecs_json");

        sqlx::query(
            r#"
            UPDATE app_settings
            SET guest_visibility = $1,
                require_mfa_for_admins = $2,
                max_failed_logins = $3,
                lockout_minutes = $4,
                audit_retention_days = $5,
                siem_format = $6,
                updated_at = now()
            WHERE id = 1
            "#,
        )
        .bind(guest_visibility)
        .bind(require_mfa_for_admins)
        .bind(max_fail)
        .bind(lock_min)
        .bind(retention)
        .bind(fmt)
        .execute(&self.pool)
        .await?;

        self.get_app_settings().await
    }

    /// Atomically claims the first administrator account if no admins exist yet.
    /// Locks `app_settings` row `FOR UPDATE` so concurrent requests cannot race.
    pub async fn bootstrap_first_admin(
        &self,
        username: &Username,
        email: &str,
        password_hash: &str,
    ) -> Result<UserId, AppError> {
        let mut tx = self.pool.begin().await?;
        let completed: bool = sqlx::query_scalar(
            "SELECT setup_completed FROM app_settings WHERE id = 1 FOR UPDATE",
        )
        .fetch_one(&mut *tx)
        .await?;

        let admin_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM users WHERE role = 'admin' AND is_active = TRUE",
        )
        .fetch_one(&mut *tx)
        .await?;

        if completed || admin_count > 0 {
            return Err(AppError::Duplicate(
                "initial administrator setup is already completed".to_owned(),
            ));
        }

        let id: Uuid = sqlx::query_scalar(
            r#"
            INSERT INTO users (username, email, password_hash, role, auth_provider)
            VALUES ($1, $2, $3, 'admin', 'local')
            RETURNING id
            "#,
        )
        .bind(username.as_str())
        .bind(email.trim().to_ascii_lowercase())
        .bind(password_hash)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_user_dup)?;

        sqlx::query("UPDATE app_settings SET setup_completed = TRUE, updated_at = now() WHERE id = 1")
            .execute(&mut *tx)
            .await?;

        tx.commit().await?;
        Ok(UserId(id))
    }

    pub async fn find_user_by_username(
        &self,
        username: &Username,
    ) -> Result<Option<UserRecord>, AppError> {
        let row = sqlx::query(
            r#"
            SELECT id, username, email, password_hash, role, is_active,
                   mfa_enabled, mfa_secret_enc, mfa_recovery_hashes, auth_provider, oidc_subject,
                   failed_login_attempts, locked_until, sessions_valid_after
            FROM users WHERE username = $1
            "#,
        )
        .bind(username.as_str())
        .fetch_optional(&self.pool)
        .await?;
        row.map(row_to_user).transpose()
    }

    pub async fn find_user_by_id(&self, id: UserId) -> Result<Option<UserRecord>, AppError> {
        let row = sqlx::query(
            r#"
            SELECT id, username, email, password_hash, role, is_active,
                   mfa_enabled, mfa_secret_enc, mfa_recovery_hashes, auth_provider, oidc_subject,
                   failed_login_attempts, locked_until, sessions_valid_after
            FROM users WHERE id = $1
            "#,
        )
        .bind(id.0)
        .fetch_optional(&self.pool)
        .await?;
        row.map(row_to_user).transpose()
    }

    pub async fn find_or_provision_oidc_user(
        &self,
        subject: &str,
        email: &str,
        preferred_username: Option<&str>,
        random_unusable_hash: &str,
    ) -> Result<UserRecord, AppError> {
        if let Some(row) = sqlx::query(
            r#"
            SELECT id, username, email, password_hash, role, is_active,
                   mfa_enabled, mfa_secret_enc, mfa_recovery_hashes, auth_provider, oidc_subject,
                   failed_login_attempts, locked_until, sessions_valid_after
            FROM users WHERE oidc_subject = $1
            "#,
        )
        .bind(subject)
        .fetch_optional(&self.pool)
        .await?
        {
            return row_to_user(row);
        }

        let base = preferred_username
            .unwrap_or_else(|| email.split('@').next().unwrap_or("sso-user"))
            .to_ascii_lowercase()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
            .take(24)
            .collect::<String>();
        let candidate = if base.len() < 3 {
            format!("sso-{}", &hex::encode(subject.as_bytes())[..8.min(subject.len() * 2)])
        } else {
            base
        };

        let row = sqlx::query(
            r#"
            INSERT INTO users (username, email, password_hash, role, auth_provider, oidc_subject)
            VALUES ($1, $2, $3, 'reader', 'oidc', $4)
            RETURNING id, username, email, password_hash, role, is_active,
                      mfa_enabled, mfa_secret_enc, mfa_recovery_hashes, auth_provider, oidc_subject,
                      failed_login_attempts, locked_until, sessions_valid_after
            "#,
        )
        .bind(&candidate)
        .bind(email.trim().to_ascii_lowercase())
        .bind(random_unusable_hash)
        .bind(subject)
        .fetch_one(&self.pool)
        .await
        .map_err(map_user_dup)?;
        row_to_user(row)
    }

    pub async fn list_users(&self) -> Result<Vec<UserSummary>, AppError> {
        let rows = sqlx::query(
            r#"
            SELECT id, username, email, role, is_active, mfa_enabled, auth_provider,
                   failed_login_attempts, locked_until
            FROM users ORDER BY role = 'admin' DESC, username ASC
            "#,
        )
        .fetch_all(&self.pool)
        .await?;

        rows.into_iter()
            .map(|r| {
                let role_raw: String = r.get("role");
                Ok(UserSummary {
                    id: UserId(r.get("id")),
                    username: r.get("username"),
                    email: r.get("email"),
                    role: Role::parse(&role_raw)?,
                    is_active: r.get("is_active"),
                    mfa_enabled: r.get("mfa_enabled"),
                    auth_provider: r.get("auth_provider"),
                    failed_login_attempts: r.get("failed_login_attempts"),
                    locked_until: r.get("locked_until"),
                })
            })
            .collect()
    }

    pub async fn create_user(
        &self,
        username: &Username,
        email: &str,
        password_hash: &str,
        role: Role,
    ) -> Result<UserId, AppError> {
        let id: Uuid = sqlx::query_scalar(
            r#"
            INSERT INTO users (username, email, password_hash, role, auth_provider)
            VALUES ($1, $2, $3, $4, 'local')
            RETURNING id
            "#,
        )
        .bind(username.as_str())
        .bind(email.trim().to_ascii_lowercase())
        .bind(password_hash)
        .bind(role.as_str())
        .fetch_one(&self.pool)
        .await
        .map_err(map_user_dup)?;
        Ok(UserId(id))
    }

    /// Updates a user's role while preventing demotion of the last active administrator.
    pub async fn update_user_role(&self, user_id: UserId, role: Role) -> Result<(), AppError> {
        let mut tx = self.pool.begin().await?;
        let current_role: Option<String> =
            sqlx::query_scalar("SELECT role FROM users WHERE id = $1 FOR UPDATE")
                .bind(user_id.0)
                .fetch_optional(&mut *tx)
                .await?;

        let Some(cur) = current_role else {
            return Err(AppError::NotFound("user not found".to_owned()));
        };

        if cur == "admin" && role != Role::Admin {
            let active_admins: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM users WHERE role = 'admin' AND is_active = TRUE",
            )
            .fetch_one(&mut *tx)
            .await?;
            if active_admins <= 1 {
                return Err(AppError::Validation(
                    "cannot demote the last active administrator".to_owned(),
                ));
            }
        }

        sqlx::query("UPDATE users SET role = $2, updated_at = now() WHERE id = $1")
            .bind(user_id.0)
            .bind(role.as_str())
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn set_user_active(&self, user_id: UserId, is_active: bool) -> Result<(), AppError> {
        let mut tx = self.pool.begin().await?;
        if !is_active {
            let cur_role: Option<String> =
                sqlx::query_scalar("SELECT role FROM users WHERE id = $1 FOR UPDATE")
                    .bind(user_id.0)
                    .fetch_optional(&mut *tx)
                    .await?;
            if cur_role.as_deref() == Some("admin") {
                let active_admins: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM users WHERE role = 'admin' AND is_active = TRUE",
                )
                .fetch_one(&mut *tx)
                .await?;
                if active_admins <= 1 {
                    return Err(AppError::Validation(
                        "cannot deactivate the last active administrator".to_owned(),
                    ));
                }
            }
        }
        sqlx::query("UPDATE users SET is_active = $2, updated_at = now() WHERE id = $1")
            .bind(user_id.0)
            .bind(is_active)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn save_mfa_secret(
        &self,
        user_id: UserId,
        secret_enc: &str,
        recovery_hashes: &[String],
        enabled: bool,
    ) -> Result<(), AppError> {
        let json_hashes = serde_json::to_value(recovery_hashes)
            .map_err(|e| AppError::Internal(format!("serialize recovery hashes: {e}")))?;
        sqlx::query(
            r#"
            UPDATE users
            SET mfa_secret_enc = $2, mfa_recovery_hashes = $3, mfa_enabled = $4, updated_at = now()
            WHERE id = $1
            "#,
        )
        .bind(user_id.0)
        .bind(secret_enc)
        .bind(json_hashes)
        .bind(enabled)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn consume_recovery_code(
        &self,
        user_id: UserId,
        remaining_hashes: &[String],
    ) -> Result<(), AppError> {
        let json_hashes = serde_json::to_value(remaining_hashes)
            .map_err(|e| AppError::Internal(format!("serialize recovery hashes: {e}")))?;
        sqlx::query("UPDATE users SET mfa_recovery_hashes = $2, updated_at = now() WHERE id = $1")
            .bind(user_id.0)
            .bind(json_hashes)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn disable_mfa(&self, user_id: UserId) -> Result<(), AppError> {
        sqlx::query(
            r#"
            UPDATE users
            SET mfa_enabled = FALSE, mfa_secret_enc = NULL, mfa_recovery_hashes = '[]'::jsonb, updated_at = now()
            WHERE id = $1
            "#,
        )
        .bind(user_id.0)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Increments failed login attempts and locks the account when `max_attempts` is reached.
    /// Returns `Some(locked_until)` if the account was just locked.
    pub async fn record_failed_login(
        &self,
        user_id: UserId,
        max_attempts: i32,
        lockout_minutes: i32,
    ) -> Result<(i32, Option<chrono::DateTime<chrono::Utc>>), AppError> {
        let row = sqlx::query(
            r#"
            UPDATE users
            SET failed_login_attempts = failed_login_attempts + 1,
                locked_until = CASE
                    WHEN failed_login_attempts + 1 >= $2
                        THEN clock_timestamp() + make_interval(mins => $3)
                    ELSE locked_until
                END,
                updated_at = now()
            WHERE id = $1
            RETURNING failed_login_attempts, locked_until
            "#,
        )
        .bind(user_id.0)
        .bind(max_attempts.max(3))
        .bind(lockout_minutes.max(5))
        .fetch_one(&self.pool)
        .await?;
        Ok((row.get("failed_login_attempts"), row.get("locked_until")))
    }

    pub async fn clear_failed_logins(&self, user_id: UserId) -> Result<(), AppError> {
        sqlx::query(
            "UPDATE users SET failed_login_attempts = 0, locked_until = NULL, updated_at = now() WHERE id = $1",
        )
        .bind(user_id.0)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Immediately invalidates all active sessions issued before now for the given user (CIS 6.2).
    pub async fn revoke_user_sessions(&self, user_id: UserId) -> Result<(), AppError> {
        let affected = sqlx::query(
            "UPDATE users SET sessions_valid_after = clock_timestamp(), updated_at = now() WHERE id = $1",
        )
        .bind(user_id.0)
        .execute(&self.pool)
        .await?
        .rows_affected();
        if affected == 0 {
            return Err(AppError::NotFound("user not found".to_owned()));
        }
        Ok(())
    }

    pub async fn get_sessions_valid_after(&self, user_id: UserId) -> Result<Option<i64>, AppError> {
        let ts: Option<chrono::DateTime<chrono::Utc>> = sqlx::query_scalar(
            "SELECT sessions_valid_after FROM users WHERE id = $1 AND is_active = TRUE",
        )
        .bind(user_id.0)
        .fetch_optional(&self.pool)
        .await?;
        Ok(ts.map(|t| t.timestamp()))
    }
}

fn row_to_user(row: sqlx::postgres::PgRow) -> Result<UserRecord, AppError> {
    let role_raw: String = row.get("role");
    let recovery_val: Value = row.get("mfa_recovery_hashes");
    let mfa_recovery_hashes: Vec<String> = serde_json::from_value(recovery_val).unwrap_or_default();

    Ok(UserRecord {
        id: UserId(row.get::<Uuid, _>("id")),
        username: row.get("username"),
        email: row.get("email"),
        password_hash: row.get("password_hash"),
        role: Role::parse(&role_raw)?,
        is_active: row.get("is_active"),
        mfa_enabled: row.get("mfa_enabled"),
        mfa_secret_enc: row.get("mfa_secret_enc"),
        mfa_recovery_hashes,
        auth_provider: row.get("auth_provider"),
        oidc_subject: row.get("oidc_subject"),
        failed_login_attempts: row.get("failed_login_attempts"),
        locked_until: row.get("locked_until"),
        sessions_valid_after: row.get("sessions_valid_after"),
    })
}

fn map_user_dup(err: sqlx::Error) -> AppError {
    if let sqlx::Error::Database(db) = &err {
        if db.code().as_deref() == Some("23505") {
            return AppError::Duplicate("username or email already exists".to_owned());
        }
    }
    AppError::Database(err)
}
