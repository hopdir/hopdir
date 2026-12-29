//! Storage: one interface over SQLite (default for self-hosting) and
//! PostgreSQL (hosted), README §5.7. The schema is portable SQL
//! (`migrations/`), so both backends run the same statements; only the pool
//! differs. Times are Unix seconds.

use std::str::FromStr;

use sqlx::{
    FromRow, PgPool, SqlitePool,
    postgres::PgPoolOptions,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions},
};

use hopdir_proto::coord::{TrustAsk, TrustDevice, TrustEntry, TrustKind, TrustOffer, TrustView};

use crate::secret;

/// Storage failure.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// The database refused or failed.
    #[error("database: {0}")]
    Db(#[from] sqlx::Error),
    /// Migrations failed.
    #[error("database migration: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),
    /// The URL names no supported database.
    #[error("unsupported database URL {0:?} (use sqlite://… or postgres://…)")]
    Url(String),
}

type Result<T> = std::result::Result<T, StoreError>;

#[derive(Clone, Debug)]
enum Pool {
    Sqlite(SqlitePool),
    Pg(PgPool),
}

/// Runs the same statement on whichever pool is in use.
macro_rules! on_pool {
    ($store:expr, $pool:ident => $body:expr) => {
        match &$store.pool {
            Pool::Sqlite($pool) => $body,
            Pool::Pg($pool) => $body,
        }
    };
}

/// The database.
#[derive(Clone, Debug)]
pub struct Store {
    pool: Pool,
}

/// An account.
#[derive(Clone, Debug, PartialEq, Eq, FromRow)]
pub struct Account {
    /// Id.
    pub id: String,
    /// E-mail address (lowercase).
    pub email: String,
}

/// What an account may use the server for, on one that charges (ADR 0083).
#[derive(Clone, Debug, PartialEq, Eq, FromRow)]
pub struct Billing {
    /// When the account was created, which starts its trial (Unix seconds).
    pub created_at: i64,
    /// Until when its subscription is paid (Unix seconds); none if never.
    pub paid_until: Option<i64>,
    /// The plan the subscription is for, as people read it (ADR 0115).
    pub plan: Option<String>,
}

/// A registered device.
#[derive(Clone, Debug, PartialEq, Eq, FromRow)]
pub struct Device {
    /// Id.
    pub id: String,
    /// Owning account.
    pub account_id: String,
    /// Name, unique among the account's live devices.
    pub name: String,
    /// Operating system.
    pub os: String,
    /// Public key, hex.
    pub public_key: String,
    /// Last contact.
    pub last_seen_at: Option<i64>,
    /// When it was revoked.
    pub revoked_at: Option<i64>,
    /// `device` for a computer, `phone` for a phone or a TV (ADR 0106), or
    /// `gateway` for a phone whose app has not been updated since.
    pub kind: String,
    /// It has signed in and waits to be confirmed from another device
    /// (ADR 0107).
    pub waiting: bool,
    /// The icon its user chose (ADR 0112).
    pub icon: Option<String>,
}

impl Device {
    /// Whether this is a computer, and not a phone or a TV.
    pub fn is_computer(&self) -> bool {
        self.kind == "device"
    }
}

/// A phone to tell about something (ADR 0108).
#[derive(Clone, Debug, PartialEq, Eq, FromRow)]
pub struct PushPhone {
    /// The device's id.
    pub id: String,
    /// `ios` or `android`.
    pub os: String,
    /// Its address at Apple or Google.
    pub push_token: String,
}

/// Installation counts (ADR 0085).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallStats {
    /// Accounts on this server.
    pub accounts: i64,
    /// Every id that ever sent a ping, made-up ones included.
    pub pinged: i64,
    /// Installations seen on at least two different days.
    pub total: i64,
    /// First seen in the last 7 days.
    pub new_7: i64,
    /// Seen today (UTC).
    pub active_1: i64,
    /// Seen in the last 7 days.
    pub active_7: i64,
    /// Seen in the last 30 days.
    pub active_30: i64,
    /// Installations by system.
    pub by_os: Vec<(String, i64)>,
    /// Versions of those seen in the last 30 days.
    pub versions: Vec<(String, i64)>,
}

/// A pending device sign-in.
#[derive(Clone, Debug, PartialEq, Eq, FromRow)]
pub struct LoginRequest {
    /// The code shown to the user.
    pub code: String,
    /// Device key, hex.
    pub device_public_key: String,
    /// Suggested name.
    pub name: String,
    /// Operating system.
    pub os: String,
    /// Text the device must sign.
    pub challenge: String,
    /// `pending`, `approved`, `denied` or `done`.
    pub status: String,
    /// The approving account.
    pub account_id: Option<String>,
    /// Expiry.
    pub expires_at: i64,
}

/// A device's row for [`Store::trust_view`].
#[derive(FromRow)]
struct TrustRow {
    id: String,
    name: String,
    os: String,
    public_key: String,
    kind: String,
    ask_commit: Option<String>,
    ask_nonce: Option<String>,
    offer_by: Option<String>,
    offer_nonce: Option<String>,
    offer_head: Option<String>,
}

impl TrustRow {
    fn device(self) -> TrustDevice {
        let offer = match (self.offer_by, self.offer_nonce, self.offer_head) {
            (Some(by), Some(nonce), Some(head)) => Some(TrustOffer { by, nonce, head }),
            _ => None,
        };
        TrustDevice {
            kind: if self.kind == "phone" {
                TrustKind::Phone
            } else {
                TrustKind::Computer
            },
            ask: self.ask_commit.map(|commit| TrustAsk {
                commit,
                offer,
                nonce: self.ask_nonce,
            }),
            id: self.id,
            name: self.name,
            os: self.os,
            public_key: self.public_key,
        }
    }
}

macro_rules! device_columns {
    () => {
        "id, account_id, name, os, public_key, last_seen_at, revoked_at, kind, waiting, icon"
    };
}

macro_rules! login_columns {
    () => {
        "code, device_public_key, name, os, challenge, status, account_id, expires_at"
    };
}

impl Store {
    /// Opens `sqlite://path` (created if missing; `sqlite::memory:` for
    /// tests) or `postgres://…`, and applies migrations.
    pub async fn open(url: &str) -> Result<Self> {
        let pool = if url.starts_with("sqlite:") {
            let opts = SqliteConnectOptions::from_str(url)?
                .create_if_missing(true)
                .foreign_keys(true)
                .journal_mode(SqliteJournalMode::Wal);
            // An in-memory database exists once per connection.
            let max = if url.contains(":memory:") { 1 } else { 8 };
            Pool::Sqlite(
                SqlitePoolOptions::new()
                    .max_connections(max)
                    .connect_with(opts)
                    .await?,
            )
        } else if url.starts_with("postgres:") || url.starts_with("postgresql:") {
            Pool::Pg(
                PgPoolOptions::new()
                    .max_connections(16)
                    .connect(url)
                    .await?,
            )
        } else {
            return Err(StoreError::Url(url.to_owned()));
        };
        let me = Self { pool };
        let migrator = sqlx::migrate!("./migrations");
        on_pool!(me, p => migrator.run(p).await?);
        Ok(me)
    }

    /// `sqlite` or `postgres`.
    pub fn backend(&self) -> &'static str {
        match self.pool {
            Pool::Sqlite(_) => "sqlite",
            Pool::Pg(_) => "postgres",
        }
    }

    // ---- accounts -------------------------------------------------------

    /// The account with this e-mail address.
    pub async fn account_by_email(&self, email: &str) -> Result<Option<Account>> {
        let email = email.trim().to_lowercase();
        Ok(on_pool!(self, p => sqlx::query_as::<_, Account>(
            "SELECT id, email FROM accounts WHERE email = $1")
            .bind(&email).fetch_optional(p).await?))
    }

    /// The account with this id.
    pub async fn account(&self, id: &str) -> Result<Option<Account>> {
        Ok(on_pool!(self, p => sqlx::query_as::<_, Account>(
            "SELECT id, email FROM accounts WHERE id = $1")
            .bind(id).fetch_optional(p).await?))
    }

    /// Counts an installation's ping (ADR 0085): its system and version,
    /// and that it was seen today.
    pub async fn record_install(
        &self,
        id: &str,
        os: &str,
        arch: &str,
        version: &str,
        now: i64,
    ) -> Result<()> {
        let day = now.div_euclid(86_400);
        on_pool!(self, p => {
            sqlx::query(
                "INSERT INTO installs (id, os, arch, version, first_seen, last_seen) \
                 VALUES ($1, $2, $3, $4, $5, $5) ON CONFLICT (id) DO UPDATE SET \
                 os = excluded.os, arch = excluded.arch, version = excluded.version, \
                 last_seen = excluded.last_seen")
                .bind(id).bind(os).bind(arch).bind(version).bind(now).execute(p).await?;
            sqlx::query(
                "INSERT INTO install_days (install_id, day) VALUES ($1, $2) \
                 ON CONFLICT (install_id, day) DO NOTHING")
                .bind(id).bind(day).execute(p).await?;
        });
        Ok(())
    }

    /// Whether this installation id was seen before.
    pub async fn install_known(&self, id: &str) -> Result<bool> {
        Ok(on_pool!(self, p => sqlx::query_as::<_, (i64,)>(
            "SELECT COUNT(*) FROM installs WHERE id = $1")
            .bind(id).fetch_one(p).await?)
        .0 > 0)
    }

    /// The installation counts (ADR 0085). Only installations seen on at
    /// least two different days count, so ids a script makes up once are
    /// left out; `pinged` counts every id.
    pub async fn install_stats(&self, now: i64) -> Result<InstallStats> {
        macro_rules! real {
            () => {
                "SELECT install_id FROM install_days GROUP BY install_id HAVING COUNT(*) >= 2"
            };
        }
        const ACTIVE: &str = concat!(
            "SELECT COUNT(DISTINCT install_id) FROM install_days WHERE day >= $1 AND install_id IN (",
            real!(),
            ")"
        );
        const SINCE: &str = concat!(
            "SELECT COUNT(*) FROM installs WHERE first_seen >= $1 AND id IN (",
            real!(),
            ")"
        );
        const PINGED: &str = "SELECT COUNT(*) FROM installs WHERE first_seen >= $1";
        const BY_OS: &str = concat!(
            "SELECT os, COUNT(*) FROM installs WHERE id IN (",
            real!(),
            ") GROUP BY os ORDER BY COUNT(*) DESC, os"
        );
        const VERSIONS: &str = concat!(
            "SELECT version, COUNT(*) FROM installs WHERE last_seen >= $1 AND id IN (",
            real!(),
            ") GROUP BY version ORDER BY COUNT(*) DESC, version"
        );
        let today = now.div_euclid(86_400);
        let since = |days: i64| today - days + 1;
        let one = |q: &'static str, v: i64| async move {
            Ok::<i64, StoreError>(
                on_pool!(self, p => sqlx::query_as::<_, (i64,)>(q)
                .bind(v).fetch_one(p).await?)
                .0,
            )
        };
        let accounts = on_pool!(self, p => sqlx::query_as::<_, (i64,)>(
            "SELECT COUNT(*) FROM accounts").fetch_one(p).await?)
        .0;
        let by_os = on_pool!(self, p => sqlx::query_as::<_, (String, i64)>(BY_OS)
            .fetch_all(p).await?);
        let versions = on_pool!(self, p => sqlx::query_as::<_, (String, i64)>(VERSIONS)
            .bind(since(30) * 86_400).fetch_all(p).await?);
        Ok(InstallStats {
            accounts,
            pinged: one(PINGED, i64::MIN).await?,
            total: one(SINCE, i64::MIN).await?,
            new_7: one(SINCE, since(7) * 86_400).await?,
            active_1: one(ACTIVE, since(1)).await?,
            active_7: one(ACTIVE, since(7)).await?,
            active_30: one(ACTIVE, since(30)).await?,
            by_os,
            versions,
        })
    }

    /// An account's creation time, the time its subscription is paid until
    /// (ADR 0083) and the plan it is for (ADR 0115).
    pub async fn account_billing(&self, id: &str) -> Result<Option<Billing>> {
        Ok(on_pool!(self, p => sqlx::query_as::<_, Billing>(
            "SELECT created_at, paid_until, plan FROM accounts WHERE id = $1")
            .bind(id).fetch_optional(p).await?))
    }

    /// Sets the time the account's subscription is paid until (none: never
    /// paid) and the plan it is for (none: as it was). Returns false if no
    /// account has this e-mail.
    pub async fn set_paid_until(
        &self,
        email: &str,
        until: Option<i64>,
        plan: Option<&str>,
    ) -> Result<bool> {
        let email = email.trim().to_lowercase();
        let n = on_pool!(self, p => sqlx::query(
            "UPDATE accounts SET paid_until = $1, plan = COALESCE($2, plan) WHERE email = $3")
            .bind(until).bind(plan).bind(&email).execute(p).await?.rows_affected());
        Ok(n > 0)
    }

    /// The account for this e-mail, created if new.
    pub async fn account_for_email(&self, email: &str, now: i64) -> Result<Account> {
        let email = email.trim().to_lowercase();
        if let Some(a) = self.account_by_email(&email).await? {
            return Ok(a);
        }
        let id = secret::id();
        let inserted = on_pool!(self, p => sqlx::query(
            "INSERT INTO accounts (id, email, created_at) VALUES ($1, $2, $3) ON CONFLICT (email) DO NOTHING")
            .bind(&id).bind(&email).bind(now).execute(p).await?.rows_affected());
        if inserted == 0 {
            // Created concurrently.
            if let Some(a) = self.account_by_email(&email).await? {
                return Ok(a);
            }
        }
        Ok(Account { id, email })
    }

    /// The account linked to an external identity, or the account of the
    /// verified e-mail address (linking the identity to it), or a new one.
    pub async fn account_for_identity(
        &self,
        provider: &str,
        provider_user_id: &str,
        verified_email: &str,
        now: i64,
    ) -> Result<Account> {
        let linked = on_pool!(self, p => sqlx::query_as::<_, Account>(
            "SELECT a.id, a.email FROM accounts a JOIN identities i ON i.account_id = a.id \
             WHERE i.provider = $1 AND i.provider_user_id = $2")
            .bind(provider).bind(provider_user_id).fetch_optional(p).await?);
        if let Some(a) = linked {
            return Ok(a);
        }
        let account = self.account_for_email(verified_email, now).await?;
        on_pool!(self, p => sqlx::query(
            "INSERT INTO identities (account_id, provider, provider_user_id) VALUES ($1, $2, $3) \
             ON CONFLICT (provider, provider_user_id) DO NOTHING")
            .bind(&account.id).bind(provider).bind(provider_user_id).execute(p).await?.rows_affected());
        Ok(account)
    }

    /// The account's user ids at an external sign-in provider.
    pub async fn identities(&self, account_id: &str, provider: &str) -> Result<Vec<String>> {
        let rows: Vec<(String,)> = on_pool!(self, p => sqlx::query_as(
            "SELECT provider_user_id FROM identities WHERE account_id = $1 AND provider = $2")
            .bind(account_id).bind(provider).fetch_all(p).await?);
        Ok(rows.into_iter().map(|(id,)| id).collect())
    }

    /// Deletes an account and everything that belongs to it (ADR 0096): its
    /// identities, password, devices and their tokens, sign-ins and browser
    /// sessions go with its row, and so do unused sign-in links to its
    /// address. Returns false if there is no such account.
    pub async fn delete_account(&self, id: &str) -> Result<bool> {
        let n = on_pool!(self, p => {
            let mut tx = p.begin().await?;
            sqlx::query(
                "DELETE FROM magic_links WHERE email = (SELECT email FROM accounts WHERE id = $1)")
                .bind(id).execute(&mut *tx).await?;
            let n = sqlx::query("DELETE FROM accounts WHERE id = $1")
                .bind(id).execute(&mut *tx).await?.rows_affected();
            tx.commit().await?;
            n
        });
        Ok(n == 1)
    }

    /// Sets the local password (an Argon2 PHC string) of an account.
    pub async fn set_password(&self, account_id: &str, hash: &str) -> Result<()> {
        on_pool!(self, p => sqlx::query(
            "INSERT INTO passwords (account_id, hash) VALUES ($1, $2) \
             ON CONFLICT (account_id) DO UPDATE SET hash = excluded.hash")
            .bind(account_id).bind(hash).execute(p).await?.rows_affected());
        Ok(())
    }

    /// The local password hash of the account with this e-mail.
    pub async fn password_for(&self, email: &str) -> Result<Option<(Account, String)>> {
        let email = email.trim().to_lowercase();
        let row: Option<(String, String, String)> = on_pool!(self, p => sqlx::query_as(
            "SELECT a.id, a.email, w.hash FROM accounts a JOIN passwords w ON w.account_id = a.id \
             WHERE a.email = $1")
            .bind(&email).fetch_optional(p).await?);
        Ok(row.map(|(id, email, hash)| (Account { id, email }, hash)))
    }

    // ---- sign-in requests ------------------------------------------------

    /// Records a new sign-in request. Fails on a code collision (retry).
    #[allow(clippy::too_many_arguments)] // One row's columns.
    pub async fn create_login(
        &self,
        code: &str,
        poll_hash: &str,
        public_key: &str,
        name: &str,
        os: &str,
        challenge: &str,
        expires_at: i64,
    ) -> Result<()> {
        on_pool!(self, p => sqlx::query(
            "INSERT INTO login_requests (code, poll_hash, device_public_key, name, os, challenge, status, expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6, 'pending', $7)")
            .bind(code).bind(poll_hash).bind(public_key).bind(name).bind(os)
            .bind(challenge).bind(expires_at).execute(p).await?.rows_affected());
        Ok(())
    }

    /// The request with this user code, if not expired.
    pub async fn login_by_code(&self, code: &str, now: i64) -> Result<Option<LoginRequest>> {
        let q = concat!(
            "SELECT ",
            login_columns!(),
            " FROM login_requests WHERE code = $1 AND expires_at > $2"
        );
        Ok(on_pool!(self, p => sqlx::query_as::<_, LoginRequest>(q)
            .bind(code).bind(now).fetch_optional(p).await?))
    }

    /// The request with this poll secret (hashed), expired or not.
    pub async fn login_by_poll(&self, poll_hash: &str) -> Result<Option<LoginRequest>> {
        let q = concat!(
            "SELECT ",
            login_columns!(),
            " FROM login_requests WHERE poll_hash = $1"
        );
        Ok(on_pool!(self, p => sqlx::query_as::<_, LoginRequest>(q)
            .bind(poll_hash).fetch_optional(p).await?))
    }

    /// Approves or denies a pending request. Returns false if it was not
    /// pending (or expired).
    pub async fn decide_login(
        &self,
        code: &str,
        account_id: &str,
        approve: bool,
        now: i64,
    ) -> Result<bool> {
        let status = if approve { "approved" } else { "denied" };
        let n = on_pool!(self, p => sqlx::query(
            "UPDATE login_requests SET status = $1, account_id = $2 \
             WHERE code = $3 AND status = 'pending' AND expires_at > $4")
            .bind(status).bind(account_id).bind(code).bind(now).execute(p).await?.rows_affected());
        Ok(n == 1)
    }

    /// Marks an approved request used. Returns false if another poll won.
    pub async fn finish_login(&self, code: &str) -> Result<bool> {
        let n = on_pool!(self, p => sqlx::query(
            "UPDATE login_requests SET status = 'done' WHERE code = $1 AND status = 'approved'")
            .bind(code).execute(p).await?.rows_affected());
        Ok(n == 1)
    }

    // ---- devices ----------------------------------------------------------

    /// Registers a device key in an account. Signing in again with a key the
    /// account already has keeps that device (and its name); a key that
    /// belongs to another account is revoked there first (a key has one
    /// owner). The name gets `-2`, `-3`… if taken.
    pub async fn register_device(
        &self,
        account_id: &str,
        name: &str,
        os: &str,
        public_key: &str,
        kind: &str,
        now: i64,
    ) -> Result<Device> {
        if let Some(d) = self.device_by_key(public_key).await? {
            if d.account_id == account_id {
                on_pool!(self, p => sqlx::query("UPDATE devices SET os = $1 WHERE id = $2")
                    .bind(os).bind(&d.id).execute(p).await?.rows_affected());
                return Ok(Device {
                    os: os.to_owned(),
                    ..d
                });
            }
            self.revoke_device(&d.id, now).await?;
        }
        let taken: Vec<String> = self
            .devices(account_id)
            .await?
            .into_iter()
            .map(|d| d.name)
            .collect();
        let mut candidate = name.to_owned();
        let mut n = 2;
        while taken.contains(&candidate) {
            candidate = format!("{name}-{n}");
            n += 1;
        }
        let id = secret::id();
        on_pool!(self, p => sqlx::query(
            "INSERT INTO devices (id, account_id, name, os, public_key, created_at, last_seen_at, kind) \
             VALUES ($1, $2, $3, $4, $5, $6, $6, $7)")
            .bind(&id).bind(account_id).bind(&candidate).bind(os).bind(public_key).bind(now).bind(kind)
            .execute(p).await?.rows_affected());
        Ok(Device {
            id,
            account_id: account_id.to_owned(),
            name: candidate,
            os: os.to_owned(),
            public_key: public_key.to_owned(),
            last_seen_at: Some(now),
            revoked_at: None,
            kind: kind.to_owned(),
            waiting: false,
            icon: None,
        })
    }

    /// The account's live (not revoked) devices, by name.
    pub async fn devices(&self, account_id: &str) -> Result<Vec<Device>> {
        let q = concat!(
            "SELECT ",
            device_columns!(),
            " FROM devices WHERE account_id = $1 AND revoked_at IS NULL ORDER BY name"
        );
        Ok(on_pool!(self, p => sqlx::query_as::<_, Device>(q)
            .bind(account_id).fetch_all(p).await?))
    }

    /// A device by id, revoked or not.
    pub async fn device(&self, id: &str) -> Result<Option<Device>> {
        let q = concat!("SELECT ", device_columns!(), " FROM devices WHERE id = $1");
        Ok(on_pool!(self, p => sqlx::query_as::<_, Device>(q)
            .bind(id).fetch_optional(p).await?))
    }

    /// The live device with this key.
    pub async fn device_by_key(&self, public_key: &str) -> Result<Option<Device>> {
        let q = concat!(
            "SELECT ",
            device_columns!(),
            " FROM devices WHERE public_key = $1 AND revoked_at IS NULL"
        );
        Ok(on_pool!(self, p => sqlx::query_as::<_, Device>(q)
            .bind(public_key).fetch_optional(p).await?))
    }

    /// Revokes a device and deletes its tokens. Returns false if it was
    /// already revoked.
    pub async fn revoke_device(&self, id: &str, now: i64) -> Result<bool> {
        let n = on_pool!(self, p => sqlx::query(
            "UPDATE devices SET revoked_at = $1, push_token = NULL WHERE id = $2 AND revoked_at IS NULL")
            .bind(now).bind(id).execute(p).await?.rows_affected());
        on_pool!(self, p => sqlx::query("DELETE FROM device_tokens WHERE device_id = $1")
            .bind(id).execute(p).await?.rows_affected());
        Ok(n == 1)
    }

    /// Makes `public_key` the key of the phone `id`.
    pub async fn set_phone_key(&self, id: &str, public_key: &str) -> Result<()> {
        on_pool!(self, p => sqlx::query(
            "UPDATE devices SET public_key = $1, kind = 'phone' \
             WHERE id = $2 AND kind <> 'device' AND revoked_at IS NULL")
            .bind(public_key).bind(id).execute(p).await?.rows_affected());
        Ok(())
    }

    /// Where Apple or Google reach the phone `id`; `None` forgets it. Another
    /// sign-in of the same phone no longer has it.
    pub async fn set_push_token(&self, id: &str, token: Option<&str>) -> Result<()> {
        on_pool!(self, p => sqlx::query("UPDATE devices SET push_token = NULL WHERE push_token = $1")
            .bind(token).execute(p).await?.rows_affected());
        on_pool!(self, p => sqlx::query("UPDATE devices SET push_token = $1 WHERE id = $2")
            .bind(token).bind(id).execute(p).await?.rows_affected());
        Ok(())
    }

    /// The account's phones that can approve a device and want to be told.
    pub async fn push_tokens(&self, account_id: &str) -> Result<Vec<PushPhone>> {
        Ok(on_pool!(self, p => sqlx::query_as(
            "SELECT id, os, push_token FROM devices WHERE account_id = $1 \
             AND revoked_at IS NULL AND NOT waiting AND push_token IS NOT NULL")
            .bind(account_id).fetch_all(p).await?))
    }

    /// How a computer is shown; `None` for the icon of its system.
    pub async fn set_icon(&self, id: &str, icon: Option<&str>) -> Result<()> {
        on_pool!(self, p => sqlx::query("UPDATE devices SET icon = $1 WHERE id = $2")
            .bind(icon).bind(id).execute(p).await?.rows_affected());
        Ok(())
    }

    /// Renames a device. Returns false, and changes nothing, if another
    /// device of the account has the name.
    pub async fn rename_device(&self, d: &Device, name: &str) -> Result<bool> {
        let others = self.devices(&d.account_id).await?;
        if others.iter().any(|o| o.id != d.id && o.name == name) {
            return Ok(false);
        }
        on_pool!(self, p => sqlx::query("UPDATE devices SET name = $1 WHERE id = $2")
            .bind(name).bind(&d.id).execute(p).await?.rows_affected());
        Ok(true)
    }

    /// Records contact with a device.
    pub async fn touch_device(&self, id: &str, now: i64) -> Result<()> {
        on_pool!(self, p => sqlx::query("UPDATE devices SET last_seen_at = $1 WHERE id = $2")
            .bind(now).bind(id).execute(p).await?.rows_affected());
        Ok(())
    }

    // ---- the signed list of devices (ADR 0107) ---------------------------

    /// The account's signed list, oldest entry first.
    pub async fn trust_chain(&self, account_id: &str) -> Result<Vec<TrustEntry>> {
        let rows: Vec<(String, String, String, Option<String>)> = on_pool!(self, p => sqlx::query_as(
            "SELECT body, signer, signature, proof FROM trust_entries WHERE account_id = $1 ORDER BY seq")
            .bind(account_id).fetch_all(p).await?);
        Ok(rows
            .into_iter()
            .map(|(body, signer, signature, proof)| TrustEntry {
                body,
                signer,
                signature,
                proof,
            })
            .collect())
    }

    /// Adds the entry number `seq`, counted from 0. Returns false if another
    /// one has that number already.
    pub async fn add_trust_entry(
        &self,
        account_id: &str,
        seq: usize,
        e: &TrustEntry,
    ) -> Result<bool> {
        let seq = i64::try_from(seq).unwrap_or(i64::MAX);
        let n = on_pool!(self, p => sqlx::query(
            "INSERT INTO trust_entries (account_id, seq, body, signer, signature, proof) \
             VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (account_id, seq) DO NOTHING")
            .bind(account_id).bind(seq).bind(&e.body).bind(&e.signer).bind(&e.signature).bind(&e.proof)
            .execute(p).await?.rows_affected());
        Ok(n == 1)
    }

    /// The list, and every live device with its ask.
    pub async fn trust_view(&self, account_id: &str) -> Result<TrustView> {
        let rows: Vec<TrustRow> = on_pool!(self, p => sqlx::query_as(
            "SELECT id, name, os, public_key, kind, ask_commit, ask_nonce, offer_by, offer_nonce, offer_head \
             FROM devices WHERE account_id = $1 AND revoked_at IS NULL AND kind <> 'gateway' ORDER BY name")
            .bind(account_id).fetch_all(p).await?);
        Ok(TrustView {
            chain: self.trust_chain(account_id).await?,
            devices: rows.into_iter().map(TrustRow::device).collect(),
        })
    }

    /// A device that can be confirmed has signed in. With `others` in the
    /// account it waits; without, whatever list there was is of no use to
    /// anyone.
    pub async fn begin_trust(&self, d: &Device, others: bool) -> Result<()> {
        if !others {
            on_pool!(self, p => sqlx::query("DELETE FROM trust_entries WHERE account_id = $1")
                .bind(&d.account_id).execute(p).await?.rows_affected());
        }
        on_pool!(self, p => sqlx::query(
            "UPDATE devices SET waiting = $1, ask_commit = NULL, ask_nonce = NULL, \
             offer_by = NULL, offer_nonce = NULL, offer_head = NULL WHERE id = $2")
            .bind(others).bind(&d.id).execute(p).await?.rows_affected());
        Ok(())
    }

    /// The device asks to be confirmed, from the beginning; the same ask sent
    /// twice changes nothing.
    pub async fn ask_trust(&self, device_id: &str, commit: &str) -> Result<()> {
        on_pool!(self, p => sqlx::query(
            "UPDATE devices SET ask_commit = $1, ask_nonce = NULL, \
             offer_by = NULL, offer_nonce = NULL, offer_head = NULL \
             WHERE id = $2 AND (ask_commit IS NULL OR ask_commit <> $1)")
            .bind(commit).bind(device_id).execute(p).await?.rows_affected());
        Ok(())
    }

    /// Another device begins to confirm `device_id`. Returns false if that
    /// one asks anew or has answered an offer already.
    pub async fn offer_trust(
        &self,
        account_id: &str,
        device_id: &str,
        commit: &str,
        offer: &TrustOffer,
    ) -> Result<bool> {
        let n = on_pool!(self, p => sqlx::query(
            "UPDATE devices SET offer_by = $1, offer_nonce = $2, offer_head = $3 \
             WHERE id = $4 AND account_id = $5 AND ask_commit = $6 AND ask_nonce IS NULL \
             AND revoked_at IS NULL")
            .bind(&offer.by).bind(&offer.nonce).bind(&offer.head)
            .bind(device_id).bind(account_id).bind(commit).execute(p).await?.rows_affected());
        Ok(n == 1)
    }

    /// The device answers the offer. Returns false if there is none.
    pub async fn reveal_trust(&self, device_id: &str, nonce: &str) -> Result<bool> {
        let n = on_pool!(self, p => sqlx::query(
            "UPDATE devices SET ask_nonce = $1 \
             WHERE id = $2 AND offer_by IS NOT NULL AND (ask_nonce IS NULL OR ask_nonce = $1)")
            .bind(nonce).bind(device_id).execute(p).await?.rows_affected());
        Ok(n == 1)
    }

    /// A device's ask was refused.
    pub async fn ask_none(&self, account_id: &str, device_id: &str) -> Result<()> {
        on_pool!(self, p => sqlx::query(
            "UPDATE devices SET ask_commit = NULL, ask_nonce = NULL, \
             offer_by = NULL, offer_nonce = NULL, offer_head = NULL \
             WHERE account_id = $1 AND id = $2")
            .bind(account_id).bind(device_id).execute(p).await?.rows_affected());
        Ok(())
    }

    /// The device is on the list and no longer waits. `done`: it no longer
    /// asks either.
    pub async fn settle_trust(&self, account_id: &str, public_key: &str, done: bool) -> Result<()> {
        let q = if done {
            "UPDATE devices SET waiting = FALSE, ask_commit = NULL, ask_nonce = NULL, \
             offer_by = NULL, offer_nonce = NULL, offer_head = NULL \
             WHERE account_id = $1 AND public_key = $2 AND revoked_at IS NULL"
        } else {
            "UPDATE devices SET waiting = FALSE \
             WHERE account_id = $1 AND public_key = $2 AND revoked_at IS NULL"
        };
        on_pool!(self, p => sqlx::query(q)
            .bind(account_id).bind(public_key).execute(p).await?.rows_affected());
        Ok(())
    }

    // ---- device tokens ----------------------------------------------------

    /// Stores a device token (hashed).
    pub async fn add_device_token(&self, device_id: &str, token_hash: &str) -> Result<()> {
        on_pool!(self, p => sqlx::query(
            "INSERT INTO device_tokens (token_hash, device_id) VALUES ($1, $2)")
            .bind(token_hash).bind(device_id).execute(p).await?.rows_affected());
        Ok(())
    }

    /// The live device a token belongs to.
    pub async fn device_for_token(&self, token_hash: &str, now: i64) -> Result<Option<Device>> {
        let q = "SELECT d.id, d.account_id, d.name, d.os, d.public_key, d.last_seen_at, d.revoked_at, d.kind, d.waiting, d.icon \
                 FROM device_tokens t JOIN devices d ON d.id = t.device_id \
                 WHERE t.token_hash = $1 AND d.revoked_at IS NULL \
                 AND (t.expires_at IS NULL OR t.expires_at > $2)";
        Ok(on_pool!(self, p => sqlx::query_as::<_, Device>(q)
            .bind(token_hash).bind(now).fetch_optional(p).await?))
    }

    // ---- web sessions and magic links ------------------------------------

    /// Stores a browser session (hashed).
    pub async fn add_session(
        &self,
        token_hash: &str,
        account_id: &str,
        expires_at: i64,
    ) -> Result<()> {
        on_pool!(self, p => sqlx::query(
            "INSERT INTO web_sessions (token_hash, account_id, expires_at) VALUES ($1, $2, $3)")
            .bind(token_hash).bind(account_id).bind(expires_at).execute(p).await?.rows_affected());
        Ok(())
    }

    /// The account of a live browser session.
    pub async fn session_account(&self, token_hash: &str, now: i64) -> Result<Option<Account>> {
        Ok(on_pool!(self, p => sqlx::query_as::<_, Account>(
            "SELECT a.id, a.email FROM web_sessions s JOIN accounts a ON a.id = s.account_id \
             WHERE s.token_hash = $1 AND s.expires_at > $2")
            .bind(token_hash).bind(now).fetch_optional(p).await?))
    }

    /// Ends a browser session.
    pub async fn delete_session(&self, token_hash: &str) -> Result<()> {
        on_pool!(self, p => sqlx::query("DELETE FROM web_sessions WHERE token_hash = $1")
            .bind(token_hash).execute(p).await?.rows_affected());
        Ok(())
    }

    /// Stores a sign-in link (hashed).
    pub async fn add_magic_link(
        &self,
        token_hash: &str,
        email: &str,
        expires_at: i64,
    ) -> Result<()> {
        on_pool!(self, p => sqlx::query(
            "INSERT INTO magic_links (token_hash, email, expires_at) VALUES ($1, $2, $3)")
            .bind(token_hash).bind(email.trim().to_lowercase()).bind(expires_at).execute(p).await?.rows_affected());
        Ok(())
    }

    /// Uses up a sign-in link: its e-mail address if it was valid.
    pub async fn take_magic_link(&self, token_hash: &str, now: i64) -> Result<Option<String>> {
        let row: Option<(String, i64)> = on_pool!(self, p => sqlx::query_as(
            "DELETE FROM magic_links WHERE token_hash = $1 RETURNING email, expires_at")
            .bind(token_hash).fetch_optional(p).await?);
        Ok(row.filter(|(_, exp)| *exp > now).map(|(email, _)| email))
    }

    /// Deletes expired sign-in requests, sessions and links.
    pub async fn purge_expired(&self, now: i64) -> Result<()> {
        for q in [
            "DELETE FROM login_requests WHERE expires_at <= $1",
            "DELETE FROM web_sessions WHERE expires_at <= $1",
            "DELETE FROM magic_links WHERE expires_at <= $1",
        ] {
            on_pool!(self, p => sqlx::query(q).bind(now).execute(p).await?.rows_affected());
        }
        Ok(())
    }
}
