package store

import (
	"context"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// PostgresStore implements Store against PostgreSQL 17 with strict citadel schema isolation
// and a bounded connection pool suitable for 2 GB RAM hosts.
type PostgresStore struct {
	pool *pgxpool.Pool
}

// OpenPostgres creates a pgxpool constrained to MaxConns=4, MinConns=0.
func OpenPostgres(ctx context.Context, databaseURL string) (*PostgresStore, *pgxpool.Pool, error) {
	if strings.TrimSpace(databaseURL) == "" {
		return nil, nil, fmt.Errorf("DATABASE_URL is required")
	}
	cfg, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, nil, fmt.Errorf("parse DATABASE_URL: %w", err)
	}
	cfg.MaxConns = 4
	cfg.MinConns = 0
	cfg.MaxConnLifetime = 30 * time.Minute
	cfg.MaxConnIdleTime = 5 * time.Minute
	cfg.HealthCheckPeriod = 30 * time.Second

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, nil, fmt.Errorf("connect postgres: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, nil, fmt.Errorf("ping postgres: %w", err)
	}
	return &PostgresStore{pool: pool}, pool, nil
}

// Migrate runs embedded SQL migrations idempotently inside the citadel schema under an advisory lock.
func (p *PostgresStore) Migrate(ctx context.Context) error {
	conn, err := p.pool.Acquire(ctx)
	if err != nil {
		return fmt.Errorf("acquire migration connection: %w", err)
	}
	defer conn.Release()

	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock(hashtext('citadel_schema_migrate_v1'))`); err != nil {
		return fmt.Errorf("lock migration: %w", err)
	}
	defer func() {
		_, _ = conn.Exec(context.Background(), `SELECT pg_advisory_unlock(hashtext('citadel_schema_migrate_v1'))`)
	}()

	entries, err := fs.ReadDir(migrationsFS, "migrations")
	if err != nil {
		return fmt.Errorf("read migrations dir: %w", err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".sql") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)

	for _, name := range names {
		raw, err := fs.ReadFile(migrationsFS, "migrations/"+name)
		if err != nil {
			return fmt.Errorf("read migration %s: %w", name, err)
		}
		if _, err := conn.Exec(ctx, string(raw)); err != nil {
			return fmt.Errorf("exec migration %s: %w", name, err)
		}
	}
	return nil
}

func (p *PostgresStore) Ping(ctx context.Context) error {
	return p.pool.Ping(ctx)
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

func (p *PostgresStore) CreateUser(ctx context.Context, u User) (User, error) {
	if u.ID == uuid.Nil {
		u.ID = uuid.New()
	}
	now := time.Now().UTC()
	if u.CreatedAt.IsZero() {
		u.CreatedAt = now
	}
	if u.UpdatedAt.IsZero() {
		u.UpdatedAt = now
	}
	u.Email = strings.ToLower(strings.TrimSpace(u.Email))
	if u.GlobalRole == "" {
		u.GlobalRole = GlobalRoleUser
	}
	_, err := p.pool.Exec(ctx, `
		INSERT INTO citadel.users (id, email, name, password_hash, global_role, avatar_url, disabled, legacy_source, email_verified_at, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, NULLIF($6, ''), $7, NULLIF($8, ''), $9, $10, $11)
	`, u.ID, u.Email, u.Name, u.PasswordHash, u.GlobalRole, u.AvatarURL, u.Disabled, u.LegacySource, u.EmailVerifiedAt, u.CreatedAt, u.UpdatedAt)
	if err != nil {
		if isUniqueViolation(err) {
			return User{}, ErrConflict
		}
		return User{}, err
	}
	return u, nil
}

func (p *PostgresStore) UpsertMigratedUser(ctx context.Context, u User, forceUpdate bool) (User, error) {
	if u.ID == uuid.Nil {
		u.ID = uuid.New()
	}
	now := time.Now().UTC()
	if u.CreatedAt.IsZero() {
		u.CreatedAt = now
	}
	if u.UpdatedAt.IsZero() {
		u.UpdatedAt = now
	}
	u.Email = strings.ToLower(strings.TrimSpace(u.Email))

	var query string
	if forceUpdate {
		query = `
			INSERT INTO citadel.users (id, email, name, password_hash, global_role, avatar_url, disabled, legacy_source, email_verified_at, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, NULLIF($6, ''), $7, NULLIF($8, ''), $9, $10, $11)
			ON CONFLICT (id) DO UPDATE SET
				email = EXCLUDED.email,
				name = EXCLUDED.name,
				password_hash = EXCLUDED.password_hash,
				global_role = EXCLUDED.global_role,
				disabled = EXCLUDED.disabled,
				avatar_url = COALESCE(EXCLUDED.avatar_url, citadel.users.avatar_url),
				legacy_source = COALESCE(EXCLUDED.legacy_source, citadel.users.legacy_source),
				email_verified_at = COALESCE(EXCLUDED.email_verified_at, citadel.users.email_verified_at),
				updated_at = now()
		`
	} else {
		query = `
			INSERT INTO citadel.users (id, email, name, password_hash, global_role, avatar_url, disabled, legacy_source, email_verified_at, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, NULLIF($6, ''), $7, NULLIF($8, ''), $9, $10, $11)
			ON CONFLICT (id) DO NOTHING
		`
	}
	if _, err := p.pool.Exec(ctx, query,
		u.ID, u.Email, u.Name, u.PasswordHash, u.GlobalRole, u.AvatarURL, u.Disabled, u.LegacySource, u.EmailVerifiedAt, u.CreatedAt, u.UpdatedAt,
	); err != nil {
		if isUniqueViolation(err) {
			return User{}, ErrConflict
		}
		return User{}, err
	}
	stored, err := p.GetUserByID(ctx, u.ID)
	if err != nil {
		return User{}, err
	}
	if stored == nil {
		stored, err = p.GetUserByEmail(ctx, u.Email)
		if err != nil {
			return User{}, err
		}
	}
	if stored == nil {
		return User{}, ErrNotFound
	}
	return *stored, nil
}

func (p *PostgresStore) GetUserByID(ctx context.Context, id uuid.UUID) (*User, error) {
	return p.getUserWhere(ctx, `WHERE id = $1`, id)
}

func (p *PostgresStore) GetUserByEmail(ctx context.Context, email string) (*User, error) {
	return p.getUserWhere(ctx, `WHERE lower(email) = lower($1)`, strings.TrimSpace(email))
}

func (p *PostgresStore) getUserWhere(ctx context.Context, where string, arg any) (*User, error) {
	var u User
	var avatar, legacy *string
	err := p.pool.QueryRow(ctx, `
		SELECT id, email, name, password_hash, global_role, avatar_url, disabled, legacy_source, email_verified_at, created_at, updated_at
		FROM citadel.users `+where, arg).
		Scan(&u.ID, &u.Email, &u.Name, &u.PasswordHash, &u.GlobalRole, &avatar, &u.Disabled, &legacy, &u.EmailVerifiedAt, &u.CreatedAt, &u.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if avatar != nil {
		u.AvatarURL = *avatar
	}
	if legacy != nil {
		u.LegacySource = *legacy
	}
	return &u, nil
}

func (p *PostgresStore) ListUsers(ctx context.Context) ([]User, error) {
	rows, err := p.pool.Query(ctx, `
		SELECT id, email, name, password_hash, global_role, avatar_url, disabled, legacy_source, email_verified_at, created_at, updated_at
		FROM citadel.users
		ORDER BY created_at ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []User
	for rows.Next() {
		var u User
		var avatar, legacy *string
		if err := rows.Scan(&u.ID, &u.Email, &u.Name, &u.PasswordHash, &u.GlobalRole, &avatar, &u.Disabled, &legacy, &u.EmailVerifiedAt, &u.CreatedAt, &u.UpdatedAt); err != nil {
			return nil, err
		}
		if avatar != nil {
			u.AvatarURL = *avatar
		}
		if legacy != nil {
			u.LegacySource = *legacy
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (p *PostgresStore) ListSuperAdmins(ctx context.Context) ([]User, error) {
	rows, err := p.pool.Query(ctx, `
		SELECT id, email, name, password_hash, global_role, avatar_url, disabled, legacy_source, email_verified_at, created_at, updated_at
		FROM citadel.users
		WHERE global_role = $1
		ORDER BY created_at ASC
	`, GlobalRoleSuperAdmin)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []User
	for rows.Next() {
		var u User
		var avatar, legacy *string
		if err := rows.Scan(&u.ID, &u.Email, &u.Name, &u.PasswordHash, &u.GlobalRole, &avatar, &u.Disabled, &legacy, &u.EmailVerifiedAt, &u.CreatedAt, &u.UpdatedAt); err != nil {
			return nil, err
		}
		if avatar != nil {
			u.AvatarURL = *avatar
		}
		if legacy != nil {
			u.LegacySource = *legacy
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (p *PostgresStore) CountSuperAdmins(ctx context.Context) (int, error) {
	var n int
	err := p.pool.QueryRow(ctx, `SELECT COUNT(*)::int FROM citadel.users WHERE global_role = $1`, GlobalRoleSuperAdmin).Scan(&n)
	return n, err
}

func (p *PostgresStore) UpdateUserAdmin(ctx context.Context, id uuid.UUID, name, globalRole string, disabled bool) error {
	tag, err := p.pool.Exec(ctx, `
		UPDATE citadel.users
		SET name = $1, global_role = $2, disabled = $3, updated_at = now()
		WHERE id = $4
	`, name, globalRole, disabled, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *PostgresStore) UpdateUserPassword(ctx context.Context, id uuid.UUID, passwordHash string) error {
	tag, err := p.pool.Exec(ctx, `
		UPDATE citadel.users SET password_hash = $1, updated_at = now() WHERE id = $2
	`, passwordHash, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *PostgresStore) UpdateUserPasswordIfResetEligible(ctx context.Context, id uuid.UUID, passwordHash string) error {
	tag, err := p.pool.Exec(ctx, `
		UPDATE citadel.users u
		SET password_hash = $1, updated_at = now()
		WHERE u.id = $2
		  AND u.disabled = false
		  AND u.global_role = $3
		  AND NOT EXISTS (
		      SELECT 1 FROM citadel.totp_secrets t WHERE t.user_id = u.id AND t.enabled = true
		  )
	`, passwordHash, id, GlobalRoleUser)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrResetNotEligible
	}
	return nil
}

func (p *PostgresStore) CreateSession(ctx context.Context, s Session) error {
	if s.ID == uuid.Nil {
		s.ID = uuid.New()
	}
	now := time.Now().UTC()
	if s.CreatedAt.IsZero() {
		s.CreatedAt = now
	}
	if s.LastSeenAt.IsZero() {
		s.LastSeenAt = now
	}
	_, err := p.pool.Exec(ctx, `
		INSERT INTO citadel.sessions (id, user_id, token_hash, csrf_secret, ip_hash, user_agent, mfa_verified, expires_at, last_seen_at, created_at)
		VALUES ($1, $2, $3, $4, NULLIF($5, ''), NULLIF($6, ''), $7, $8, $9, $10)
	`, s.ID, s.UserID, s.TokenHash, s.CSRFSecret, s.IPHash, s.UserAgent, s.MFAVerified, s.ExpiresAt, s.LastSeenAt, s.CreatedAt)
	return err
}

func (p *PostgresStore) GetSessionByTokenHash(ctx context.Context, tokenHash string) (*Session, error) {
	var s Session
	var ipHash, ua *string
	err := p.pool.QueryRow(ctx, `
		SELECT id, user_id, token_hash, csrf_secret, ip_hash, user_agent, mfa_verified, expires_at, last_seen_at, created_at
		FROM citadel.sessions
		WHERE token_hash = $1
	`, tokenHash).Scan(&s.ID, &s.UserID, &s.TokenHash, &s.CSRFSecret, &ipHash, &ua, &s.MFAVerified, &s.ExpiresAt, &s.LastSeenAt, &s.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if ipHash != nil {
		s.IPHash = *ipHash
	}
	if ua != nil {
		s.UserAgent = *ua
	}
	return &s, nil
}

func (p *PostgresStore) TouchSession(ctx context.Context, id uuid.UUID, seenAt time.Time) error {
	_, err := p.pool.Exec(ctx, `UPDATE citadel.sessions SET last_seen_at = $1 WHERE id = $2`, seenAt.UTC(), id)
	return err
}

func (p *PostgresStore) MarkSessionMFAVerified(ctx context.Context, id uuid.UUID) error {
	_, err := p.pool.Exec(ctx, `UPDATE citadel.sessions SET mfa_verified = true WHERE id = $1`, id)
	return err
}

func (p *PostgresStore) ListSessionsByUser(ctx context.Context, userID uuid.UUID) ([]Session, error) {
	rows, err := p.pool.Query(ctx, `
		SELECT id, user_id, token_hash, csrf_secret, ip_hash, user_agent, mfa_verified, expires_at, last_seen_at, created_at
		FROM citadel.sessions
		WHERE user_id = $1 AND expires_at > now()
		ORDER BY last_seen_at DESC
	`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Session
	for rows.Next() {
		var s Session
		var ipHash, ua *string
		if err := rows.Scan(&s.ID, &s.UserID, &s.TokenHash, &s.CSRFSecret, &ipHash, &ua, &s.MFAVerified, &s.ExpiresAt, &s.LastSeenAt, &s.CreatedAt); err != nil {
			return nil, err
		}
		if ipHash != nil {
			s.IPHash = *ipHash
		}
		if ua != nil {
			s.UserAgent = *ua
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (p *PostgresStore) DeleteSession(ctx context.Context, id uuid.UUID) error {
	_, err := p.pool.Exec(ctx, `DELETE FROM citadel.sessions WHERE id = $1`, id)
	return err
}

func (p *PostgresStore) DeleteSessionByIDForUser(ctx context.Context, id, userID uuid.UUID) error {
	tag, err := p.pool.Exec(ctx, `DELETE FROM citadel.sessions WHERE id = $1 AND user_id = $2`, id, userID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *PostgresStore) DeleteOtherSessionsForUser(ctx context.Context, userID, keepSessionID uuid.UUID) error {
	_, err := p.pool.Exec(ctx, `DELETE FROM citadel.sessions WHERE user_id = $1 AND id <> $2`, userID, keepSessionID)
	return err
}

func (p *PostgresStore) DeleteSessionsByUser(ctx context.Context, userID uuid.UUID) error {
	_, err := p.pool.Exec(ctx, `DELETE FROM citadel.sessions WHERE user_id = $1`, userID)
	return err
}

func (p *PostgresStore) GetTOTP(ctx context.Context, userID uuid.UUID) (*TOTPRecord, error) {
	var rec TOTPRecord
	err := p.pool.QueryRow(ctx, `
		SELECT user_id, encrypted_secret, recovery_code_hashes, enabled, verified_at, last_used_step
		FROM citadel.totp_secrets
		WHERE user_id = $1
	`, userID).Scan(&rec.UserID, &rec.EncryptedSecret, &rec.RecoveryCodeHashes, &rec.Enabled, &rec.VerifiedAt, &rec.LastUsedStep)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &rec, nil
}

func (p *PostgresStore) UpsertTOTP(ctx context.Context, rec TOTPRecord) error {
	if rec.RecoveryCodeHashes == nil {
		rec.RecoveryCodeHashes = []string{}
	}
	_, err := p.pool.Exec(ctx, `
		INSERT INTO citadel.totp_secrets (user_id, encrypted_secret, recovery_code_hashes, enabled, verified_at, last_used_step)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (user_id) DO UPDATE SET
			encrypted_secret = EXCLUDED.encrypted_secret,
			recovery_code_hashes = EXCLUDED.recovery_code_hashes,
			enabled = EXCLUDED.enabled,
			verified_at = EXCLUDED.verified_at,
			last_used_step = GREATEST(citadel.totp_secrets.last_used_step, EXCLUDED.last_used_step)
	`, rec.UserID, rec.EncryptedSecret, rec.RecoveryCodeHashes, rec.Enabled, rec.VerifiedAt, rec.LastUsedStep)
	return err
}

func (p *PostgresStore) UpsertPendingTOTP(ctx context.Context, rec TOTPRecord) error {
	if rec.RecoveryCodeHashes == nil {
		rec.RecoveryCodeHashes = []string{}
	}
	tag, err := p.pool.Exec(ctx, `
		INSERT INTO citadel.totp_secrets (user_id, encrypted_secret, recovery_code_hashes, enabled, verified_at, last_used_step)
		VALUES ($1, $2, $3, false, NULL, 0)
		ON CONFLICT (user_id) DO UPDATE SET
			encrypted_secret = EXCLUDED.encrypted_secret,
			recovery_code_hashes = EXCLUDED.recovery_code_hashes,
			enabled = false,
			verified_at = NULL,
			last_used_step = 0
		WHERE citadel.totp_secrets.enabled = false
	`, rec.UserID, rec.EncryptedSecret, rec.RecoveryCodeHashes)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrTOTPAlreadyEnabled
	}
	return nil
}

func (p *PostgresStore) AdvanceTOTPStep(ctx context.Context, userID uuid.UUID, step int64) (bool, error) {
	tag, err := p.pool.Exec(ctx, `
		UPDATE citadel.totp_secrets
		SET last_used_step = $2
		WHERE user_id = $1 AND last_used_step < $2
	`, userID, step)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

func (p *PostgresStore) ConsumeRecoveryCode(ctx context.Context, userID uuid.UUID, codeHash string) (bool, error) {
	tx, err := p.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx)

	var hashes []string
	err = tx.QueryRow(ctx, `
		SELECT recovery_code_hashes
		FROM citadel.totp_secrets
		WHERE user_id = $1 AND enabled = true
		FOR UPDATE
	`, userID).Scan(&hashes)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}

	matchedIdx := -1
	for idx, h := range hashes {
		if subtle.ConstantTimeCompare([]byte(h), []byte(codeHash)) == 1 {
			matchedIdx = idx
			break
		}
	}
	if matchedIdx < 0 {
		return false, nil
	}

	updated := make([]string, 0, len(hashes)-1)
	updated = append(updated, hashes[:matchedIdx]...)
	updated = append(updated, hashes[matchedIdx+1:]...)

	if _, err := tx.Exec(ctx, `
		UPDATE citadel.totp_secrets
		SET recovery_code_hashes = $2
		WHERE user_id = $1 AND enabled = true
	`, userID, updated); err != nil {
		return false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return false, err
	}
	return true, nil
}

func (p *PostgresStore) DeleteTOTP(ctx context.Context, userID uuid.UUID) error {
	_, err := p.pool.Exec(ctx, `DELETE FROM citadel.totp_secrets WHERE user_id = $1`, userID)
	return err
}

func (p *PostgresStore) ListEnabledTOTPUsers(ctx context.Context) (map[uuid.UUID]bool, error) {
	rows, err := p.pool.Query(ctx, `SELECT user_id FROM citadel.totp_secrets WHERE enabled = true`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[uuid.UUID]bool)
	for rows.Next() {
		var uid uuid.UUID
		if err := rows.Scan(&uid); err != nil {
			return nil, err
		}
		out[uid] = true
	}
	return out, rows.Err()
}

func (p *PostgresStore) CreatePasskey(ctx context.Context, rec PasskeyRecord) error {
	if rec.ID == uuid.Nil {
		rec.ID = uuid.New()
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	}
	_, err := p.pool.Exec(ctx, `
		INSERT INTO citadel.passkey_credentials (id, user_id, label, credential_id, credential_json, sign_count, last_used_at, created_at)
		VALUES ($1, $2, NULLIF($3, ''), $4, $5, $6, $7, $8)
	`, rec.ID, rec.UserID, rec.Label, rec.CredentialID, rec.CredentialJSON, rec.SignCount, rec.LastUsedAt, rec.CreatedAt)
	if isUniqueViolation(err) {
		return ErrConflict
	}
	return err
}

func (p *PostgresStore) CreatePasskeyWithLimit(ctx context.Context, rec PasskeyRecord, maxPerUser int) error {
	if rec.ID == uuid.Nil {
		rec.ID = uuid.New()
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	}
	tx, err := p.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	var locked uuid.UUID
	if err := tx.QueryRow(ctx, `SELECT id FROM citadel.users WHERE id = $1 FOR UPDATE`, rec.UserID).Scan(&locked); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	var count int
	if err := tx.QueryRow(ctx, `SELECT COUNT(*)::int FROM citadel.passkey_credentials WHERE user_id = $1`, rec.UserID).Scan(&count); err != nil {
		return err
	}
	if maxPerUser > 0 && count >= maxPerUser {
		return ErrLimitReached
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO citadel.passkey_credentials (id, user_id, label, credential_id, credential_json, sign_count, last_used_at, created_at)
		VALUES ($1, $2, NULLIF($3, ''), $4, $5, $6, $7, $8)
	`, rec.ID, rec.UserID, rec.Label, rec.CredentialID, rec.CredentialJSON, rec.SignCount, rec.LastUsedAt, rec.CreatedAt); err != nil {
		if isUniqueViolation(err) {
			return ErrConflict
		}
		return err
	}
	return tx.Commit(ctx)
}

func (p *PostgresStore) ListPasskeys(ctx context.Context, userID uuid.UUID) ([]PasskeyRecord, error) {
	rows, err := p.pool.Query(ctx, `
		SELECT id, user_id, COALESCE(label, ''), credential_id, credential_json, sign_count, last_used_at, created_at
		FROM citadel.passkey_credentials
		WHERE user_id = $1
		ORDER BY created_at DESC
	`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []PasskeyRecord
	for rows.Next() {
		var rec PasskeyRecord
		var signCount int64
		if err := rows.Scan(&rec.ID, &rec.UserID, &rec.Label, &rec.CredentialID, &rec.CredentialJSON, &signCount, &rec.LastUsedAt, &rec.CreatedAt); err != nil {
			return nil, err
		}
		rec.SignCount = uint32(signCount)
		out = append(out, rec)
	}
	return out, rows.Err()
}

func (p *PostgresStore) GetUserIDByCredentialID(ctx context.Context, credID []byte) (*uuid.UUID, error) {
	var uid uuid.UUID
	err := p.pool.QueryRow(ctx, `
		SELECT user_id FROM citadel.passkey_credentials WHERE credential_id = $1
	`, credID).Scan(&uid)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &uid, nil
}

func (p *PostgresStore) UpdatePasskeySignCount(ctx context.Context, credID []byte, signCount uint32, usedAt time.Time) error {
	_, err := p.pool.Exec(ctx, `
		UPDATE citadel.passkey_credentials SET sign_count = $1, last_used_at = $2 WHERE credential_id = $3
	`, int64(signCount), usedAt.UTC(), credID)
	return err
}

func (p *PostgresStore) UpdatePasskeyAfterLogin(ctx context.Context, credID, credJSON []byte, signCount uint32, usedAt time.Time) error {
	_, err := p.pool.Exec(ctx, `
		UPDATE citadel.passkey_credentials
		SET credential_json = $1, sign_count = $2, last_used_at = $3
		WHERE credential_id = $4
	`, credJSON, int64(signCount), usedAt.UTC(), credID)
	return err
}

func (p *PostgresStore) DeletePasskey(ctx context.Context, id, userID uuid.UUID) error {
	tag, err := p.pool.Exec(ctx, `
		DELETE FROM citadel.passkey_credentials WHERE id = $1 AND user_id = $2
	`, id, userID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *PostgresStore) CountPasskeysByUser(ctx context.Context) (map[uuid.UUID]int, error) {
	rows, err := p.pool.Query(ctx, `
		SELECT user_id, COUNT(*)::int FROM citadel.passkey_credentials GROUP BY user_id
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[uuid.UUID]int)
	for rows.Next() {
		var uid uuid.UUID
		var count int
		if err := rows.Scan(&uid, &count); err != nil {
			return nil, err
		}
		out[uid] = count
	}
	return out, rows.Err()
}

func (p *PostgresStore) RegisterApp(ctx context.Context, app App, preserveExistingPolicy bool) (App, error) {
	now := time.Now().UTC()
	if app.OAuthClientID == "" {
		app.OAuthClientID = "cit_app_" + app.AppID
	}
	if app.LoginPolicy == "" {
		app.LoginPolicy = LoginPolicyOpen
	}
	if app.RegistrationPolicy == "" {
		app.RegistrationPolicy = RegistrationPolicyDisabled
	}
	if app.OAuthRedirectURIs == nil {
		app.OAuthRedirectURIs = []string{}
	}
	if app.DefinedRoles == nil {
		app.DefinedRoles = []AppRoleDefinition{}
	}
	urisJSON, err := json.Marshal(app.OAuthRedirectURIs)
	if err != nil {
		return App{}, err
	}
	rolesJSON, err := json.Marshal(app.DefinedRoles)
	if err != nil {
		return App{}, err
	}
	publicVisible := app.IsPublicVisible()
	publicMeta := SanitizeAppPublicMeta(app.PublicMeta)
	publicMetaJSON, err := json.Marshal(publicMeta)
	if err != nil {
		return App{}, err
	}

	policyExpr := "citadel.apps.login_policy"
	regPolicyExpr := "citadel.apps.registration_policy"
	pubVisExpr := "citadel.apps.public_visible"
	pubSortExpr := "citadel.apps.public_sort_order"
	pubMetaExpr := "CASE WHEN citadel.apps.public_meta IS NOT NULL AND citadel.apps.public_meta <> '{}'::jsonb THEN citadel.apps.public_meta ELSE EXCLUDED.public_meta END"
	if !preserveExistingPolicy {
		policyExpr = "EXCLUDED.login_policy"
		regPolicyExpr = "EXCLUDED.registration_policy"
		pubVisExpr = "EXCLUDED.public_visible"
		pubSortExpr = "EXCLUDED.public_sort_order"
		pubMetaExpr = "EXCLUDED.public_meta"
	}

	_, err = p.pool.Exec(ctx, fmt.Sprintf(`
		INSERT INTO citadel.apps (
			app_id, name, description, icon_url, public_url, api_origin, admin_path,
			upstream_url, health_url, login_policy, registration_policy, legacy_token_passthrough,
			oauth_client_id, oauth_redirect_uris, defined_roles,
			public_visible, public_sort_order, public_meta,
			last_registered_at, created_at, updated_at
		) VALUES (
			$1, $2, NULLIF($3, ''), NULLIF($4, ''), NULLIF($5, ''), NULLIF($6, ''), NULLIF($7, ''),
			$8, NULLIF($9, ''), $10, $11, $12,
			$13, $14::jsonb, $15::jsonb,
			$16, $17, $18::jsonb,
			$19, $19, $19
		)
		ON CONFLICT (app_id) DO UPDATE SET
			name = EXCLUDED.name,
			description = EXCLUDED.description,
			icon_url = EXCLUDED.icon_url,
			public_url = EXCLUDED.public_url,
			api_origin = EXCLUDED.api_origin,
			admin_path = EXCLUDED.admin_path,
			upstream_url = EXCLUDED.upstream_url,
			health_url = EXCLUDED.health_url,
			login_policy = %s,
			registration_policy = %s,
			legacy_token_passthrough = EXCLUDED.legacy_token_passthrough,
			oauth_redirect_uris = EXCLUDED.oauth_redirect_uris,
			defined_roles = EXCLUDED.defined_roles,
			public_visible = %s,
			public_sort_order = %s,
			public_meta = %s,
			last_registered_at = EXCLUDED.last_registered_at,
			updated_at = EXCLUDED.updated_at
	`, policyExpr, regPolicyExpr, pubVisExpr, pubSortExpr, pubMetaExpr),
		app.AppID, app.Name, app.Description, app.IconURL, app.PublicURL, app.APIOrigin, app.AdminPath,
		app.UpstreamURL, app.HealthURL, app.LoginPolicy, app.RegistrationPolicy, app.LegacyTokenPassthrough,
		app.OAuthClientID, string(urisJSON), string(rolesJSON),
		publicVisible, app.PublicSortOrder, string(publicMetaJSON),
		now,
	)
	if err != nil {
		return App{}, err
	}
	stored, err := p.GetAppByID(ctx, app.AppID)
	if err != nil {
		return App{}, err
	}
	if stored == nil {
		return App{}, ErrNotFound
	}
	return *stored, nil
}

func (p *PostgresStore) GetAppByID(ctx context.Context, appID string) (*App, error) {
	return p.getAppWhere(ctx, `WHERE app_id = $1`, appID)
}

func (p *PostgresStore) GetAppByOAuthClientID(ctx context.Context, clientID string) (*App, error) {
	return p.getAppWhere(ctx, `WHERE oauth_client_id = $1`, clientID)
}

func (p *PostgresStore) getAppWhere(ctx context.Context, where string, arg any) (*App, error) {
	var a App
	var desc, icon, pub, apiOrigin, adminPath, health *string
	var urisRaw, rolesRaw, metaRaw []byte
	var pubVisible bool
	err := p.pool.QueryRow(ctx, `
		SELECT app_id, name, description, icon_url, public_url, api_origin, admin_path,
		       upstream_url, health_url, login_policy, registration_policy, legacy_token_passthrough,
		       oauth_client_id, oauth_redirect_uris, defined_roles,
		       public_visible, public_sort_order, public_meta,
		       last_registered_at, created_at, updated_at
		FROM citadel.apps `+where, arg).
		Scan(&a.AppID, &a.Name, &desc, &icon, &pub, &apiOrigin, &adminPath,
			&a.UpstreamURL, &health, &a.LoginPolicy, &a.RegistrationPolicy, &a.LegacyTokenPassthrough,
			&a.OAuthClientID, &urisRaw, &rolesRaw,
			&pubVisible, &a.PublicSortOrder, &metaRaw,
			&a.LastRegisteredAt, &a.CreatedAt, &a.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	fillAppStrings(&a, desc, icon, pub, apiOrigin, adminPath, health)
	a.PublicVisible = &pubVisible
	_ = json.Unmarshal(urisRaw, &a.OAuthRedirectURIs)
	_ = json.Unmarshal(rolesRaw, &a.DefinedRoles)
	_ = json.Unmarshal(metaRaw, &a.PublicMeta)
	if a.OAuthRedirectURIs == nil {
		a.OAuthRedirectURIs = []string{}
	}
	if a.DefinedRoles == nil {
		a.DefinedRoles = []AppRoleDefinition{}
	}
	return &a, nil
}

func (p *PostgresStore) ListApps(ctx context.Context) ([]App, error) {
	rows, err := p.pool.Query(ctx, `
		SELECT app_id, name, description, icon_url, public_url, api_origin, admin_path,
		       upstream_url, health_url, login_policy, registration_policy, legacy_token_passthrough,
		       oauth_client_id, oauth_redirect_uris, defined_roles,
		       public_visible, public_sort_order, public_meta,
		       last_registered_at, created_at, updated_at
		FROM citadel.apps
		ORDER BY public_sort_order ASC, app_id ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []App
	for rows.Next() {
		var a App
		var desc, icon, pub, apiOrigin, adminPath, health *string
		var urisRaw, rolesRaw, metaRaw []byte
		var pubVisible bool
		if err := rows.Scan(&a.AppID, &a.Name, &desc, &icon, &pub, &apiOrigin, &adminPath,
			&a.UpstreamURL, &health, &a.LoginPolicy, &a.RegistrationPolicy, &a.LegacyTokenPassthrough,
			&a.OAuthClientID, &urisRaw, &rolesRaw,
			&pubVisible, &a.PublicSortOrder, &metaRaw,
			&a.LastRegisteredAt, &a.CreatedAt, &a.UpdatedAt); err != nil {
			return nil, err
		}
		fillAppStrings(&a, desc, icon, pub, apiOrigin, adminPath, health)
		a.PublicVisible = &pubVisible
		_ = json.Unmarshal(urisRaw, &a.OAuthRedirectURIs)
		_ = json.Unmarshal(rolesRaw, &a.DefinedRoles)
		_ = json.Unmarshal(metaRaw, &a.PublicMeta)
		if a.OAuthRedirectURIs == nil {
			a.OAuthRedirectURIs = []string{}
		}
		if a.DefinedRoles == nil {
			a.DefinedRoles = []AppRoleDefinition{}
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func fillAppStrings(a *App, desc, icon, pub, apiOrigin, adminPath, health *string) {
	if desc != nil {
		a.Description = *desc
	}
	if icon != nil {
		a.IconURL = *icon
	}
	if pub != nil {
		a.PublicURL = *pub
	}
	if apiOrigin != nil {
		a.APIOrigin = *apiOrigin
	}
	if adminPath != nil {
		a.AdminPath = *adminPath
	}
	if health != nil {
		a.HealthURL = *health
	}
}

func (p *PostgresStore) CountApps(ctx context.Context) (int, error) {
	var n int
	err := p.pool.QueryRow(ctx, `SELECT COUNT(*)::int FROM citadel.apps`).Scan(&n)
	return n, err
}

func (p *PostgresStore) UpdateAppLoginPolicy(ctx context.Context, appID, loginPolicy string) (*App, error) {
	return p.UpdateAppPolicies(ctx, appID, loginPolicy, "")
}

func (p *PostgresStore) UpdateAppPolicies(ctx context.Context, appID, loginPolicy, registrationPolicy string) (*App, error) {
	tag, err := p.pool.Exec(ctx, `
		UPDATE citadel.apps
		SET login_policy = COALESCE(NULLIF($1, ''), login_policy),
		    registration_policy = COALESCE(NULLIF($2, ''), registration_policy),
		    updated_at = now()
		WHERE app_id = $3
	`, loginPolicy, registrationPolicy, appID)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, ErrNotFound
	}
	return p.GetAppByID(ctx, appID)
}

func (p *PostgresStore) UpdateAppPortalMeta(ctx context.Context, appID string, publicVisible bool, sortOrder int, meta AppPublicMeta) (*App, error) {
	clean := SanitizeAppPublicMeta(meta)
	metaJSON, err := json.Marshal(clean)
	if err != nil {
		return nil, err
	}
	tag, err := p.pool.Exec(ctx, `
		UPDATE citadel.apps
		SET public_visible = $1,
		    public_sort_order = $2,
		    public_meta = $3::jsonb,
		    updated_at = now()
		WHERE app_id = $4
	`, publicVisible, sortOrder, string(metaJSON), appID)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, ErrNotFound
	}
	return p.GetAppByID(ctx, appID)
}

func (p *PostgresStore) GetUserAppGrant(ctx context.Context, userID uuid.UUID, appID string) (*UserAppGrant, error) {
	var g UserAppGrant
	var permsRaw []byte
	err := p.pool.QueryRow(ctx, `
		SELECT user_id, app_id, allow_login, allow_admin, app_role, custom_permissions, granted_by, updated_at
		FROM citadel.user_app_grants
		WHERE user_id = $1 AND app_id = $2
	`, userID, appID).Scan(&g.UserID, &g.AppID, &g.AllowLogin, &g.AllowAdmin, &g.AppRole, &permsRaw, &g.GrantedBy, &g.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal(permsRaw, &g.CustomPermissions)
	if g.CustomPermissions == nil {
		g.CustomPermissions = []string{}
	}
	return &g, nil
}

func (p *PostgresStore) ListAllUserAppGrants(ctx context.Context) ([]UserAppGrant, error) {
	rows, err := p.pool.Query(ctx, `
		SELECT user_id, app_id, allow_login, allow_admin, app_role, custom_permissions, granted_by, updated_at
		FROM citadel.user_app_grants
		ORDER BY app_id ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanGrants(rows)
}

func (p *PostgresStore) ListUserAppGrantsByUser(ctx context.Context, userID uuid.UUID) ([]UserAppGrant, error) {
	rows, err := p.pool.Query(ctx, `
		SELECT user_id, app_id, allow_login, allow_admin, app_role, custom_permissions, granted_by, updated_at
		FROM citadel.user_app_grants
		WHERE user_id = $1
		ORDER BY app_id ASC
	`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanGrants(rows)
}

func scanGrants(rows pgx.Rows) ([]UserAppGrant, error) {
	var out []UserAppGrant
	for rows.Next() {
		var g UserAppGrant
		var permsRaw []byte
		if err := rows.Scan(&g.UserID, &g.AppID, &g.AllowLogin, &g.AllowAdmin, &g.AppRole, &permsRaw, &g.GrantedBy, &g.UpdatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(permsRaw, &g.CustomPermissions)
		if g.CustomPermissions == nil {
			g.CustomPermissions = []string{}
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func (p *PostgresStore) UpsertUserAppGrant(ctx context.Context, grant UserAppGrant) (UserAppGrant, error) {
	if grant.CustomPermissions == nil {
		grant.CustomPermissions = []string{}
	}
	if grant.AppRole == "" {
		grant.AppRole = "viewer"
	}
	permsJSON, err := json.Marshal(grant.CustomPermissions)
	if err != nil {
		return UserAppGrant{}, err
	}
	now := time.Now().UTC()
	_, err = p.pool.Exec(ctx, `
		INSERT INTO citadel.user_app_grants (user_id, app_id, allow_login, allow_admin, app_role, custom_permissions, granted_by, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8)
		ON CONFLICT (user_id, app_id) DO UPDATE SET
			allow_login = EXCLUDED.allow_login,
			allow_admin = EXCLUDED.allow_admin,
			app_role = EXCLUDED.app_role,
			custom_permissions = EXCLUDED.custom_permissions,
			granted_by = EXCLUDED.granted_by,
			updated_at = EXCLUDED.updated_at
	`, grant.UserID, grant.AppID, grant.AllowLogin, grant.AllowAdmin, grant.AppRole, string(permsJSON), grant.GrantedBy, now)
	if err != nil {
		return UserAppGrant{}, err
	}
	grant.UpdatedAt = now
	return grant, nil
}

func (p *PostgresStore) EnsureUserAppGrantIfAbsent(ctx context.Context, grant UserAppGrant) error {
	if grant.CustomPermissions == nil {
		grant.CustomPermissions = []string{}
	}
	permsJSON, err := json.Marshal(grant.CustomPermissions)
	if err != nil {
		return err
	}
	_, err = p.pool.Exec(ctx, `
		INSERT INTO citadel.user_app_grants (user_id, app_id, allow_login, allow_admin, app_role, custom_permissions, granted_by, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, now())
		ON CONFLICT (user_id, app_id) DO NOTHING
	`, grant.UserID, grant.AppID, grant.AllowLogin, grant.AllowAdmin, grant.AppRole, string(permsJSON), grant.GrantedBy)
	return err
}

func (p *PostgresStore) RevokeAdminGrantsByUser(ctx context.Context, userID uuid.UUID) error {
	_, err := p.pool.Exec(ctx, `
		UPDATE citadel.user_app_grants
		SET allow_admin = false,
		    app_role = CASE WHEN app_role = 'admin' THEN 'viewer' ELSE app_role END,
		    custom_permissions = '[]'::jsonb,
		    updated_at = now()
		WHERE user_id = $1
		  AND (allow_admin = true OR app_role = 'admin' OR custom_permissions @> '["admin:*"]'::jsonb)
	`, userID)
	return err
}

func (p *PostgresStore) CreateOAuthCode(ctx context.Context, code OAuthCode) error {
	_, err := p.pool.Exec(ctx, `
		INSERT INTO citadel.oauth_codes (code_hash, client_id, user_id, redirect_uri, scope, code_challenge, code_challenge_method, expires_at, used_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
	`, code.CodeHash, code.ClientID, code.UserID, code.RedirectURI, code.Scope, code.CodeChallenge, code.CodeChallengeMethod, code.ExpiresAt.UTC(), code.UsedAt)
	return err
}

func (p *PostgresStore) ConsumeOAuthCode(ctx context.Context, codeHash string, now time.Time) (*OAuthCode, error) {
	var c OAuthCode
	err := p.pool.QueryRow(ctx, `
		UPDATE citadel.oauth_codes
		SET used_at = $2
		WHERE code_hash = $1 AND used_at IS NULL AND expires_at > $2
		RETURNING code_hash, client_id, user_id, redirect_uri, scope, code_challenge, code_challenge_method, expires_at, used_at
	`, codeHash, now.UTC()).Scan(&c.CodeHash, &c.ClientID, &c.UserID, &c.RedirectURI, &c.Scope, &c.CodeChallenge, &c.CodeChallengeMethod, &c.ExpiresAt, &c.UsedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func (p *PostgresStore) DeleteOAuthCodesByUser(ctx context.Context, userID uuid.UUID) error {
	_, err := p.pool.Exec(ctx, `DELETE FROM citadel.oauth_codes WHERE user_id = $1`, userID)
	return err
}

func (p *PostgresStore) CreateOAuthToken(ctx context.Context, tok OAuthToken) error {
	if tok.ID == uuid.Nil {
		tok.ID = uuid.New()
	}
	if tok.CreatedAt.IsZero() {
		tok.CreatedAt = time.Now().UTC()
	}
	if tok.Scopes == nil {
		tok.Scopes = []string{}
	}
	_, err := p.pool.Exec(ctx, `
		INSERT INTO citadel.oauth_tokens (
			id, user_id, app_id, access_token_hash, refresh_token_hash, scopes,
			expires_at, refresh_expires_at, family_id, family_expires_at, revoked_at, created_at
		)
		VALUES ($1, $2, $3, $4, NULLIF($5, ''), $6, $7, $8, $9, $10, $11, $12)
	`, tok.ID, tok.UserID, tok.AppID, tok.AccessTokenHash, tok.RefreshTokenHash, tok.Scopes,
		tok.ExpiresAt.UTC(), tok.RefreshExpiresAt, tok.FamilyID, tok.FamilyExpiresAt, tok.RevokedAt, tok.CreatedAt)
	return err
}

func (p *PostgresStore) GetOAuthTokenByAccessHash(ctx context.Context, hash string) (*OAuthToken, error) {
	return p.getOAuthTokenWhere(ctx, `WHERE access_token_hash = $1`, hash)
}

func (p *PostgresStore) GetOAuthTokenByRefreshHash(ctx context.Context, hash string) (*OAuthToken, error) {
	return p.getOAuthTokenWhere(ctx, `WHERE refresh_token_hash = $1`, hash)
}

func (p *PostgresStore) getOAuthTokenWhere(ctx context.Context, where, arg string) (*OAuthToken, error) {
	var t OAuthToken
	var refreshHash *string
	err := p.pool.QueryRow(ctx, `
		SELECT id, user_id, app_id, access_token_hash, refresh_token_hash, scopes,
		       expires_at, refresh_expires_at, family_id, family_expires_at, revoked_at, created_at
		FROM citadel.oauth_tokens `+where, arg).
		Scan(&t.ID, &t.UserID, &t.AppID, &t.AccessTokenHash, &refreshHash, &t.Scopes,
			&t.ExpiresAt, &t.RefreshExpiresAt, &t.FamilyID, &t.FamilyExpiresAt, &t.RevokedAt, &t.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if refreshHash != nil {
		t.RefreshTokenHash = *refreshHash
	}
	if t.Scopes == nil {
		t.Scopes = []string{}
	}
	return &t, nil
}

func (p *PostgresStore) ConsumeOAuthRefreshToken(ctx context.Context, refreshHash, appID string, now time.Time) (*OAuthToken, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowUTC := now.UTC()

	tx, err := p.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	var t OAuthToken
	var storedRefresh *string
	err = tx.QueryRow(ctx, `
		SELECT id, user_id, app_id, access_token_hash, refresh_token_hash, scopes,
		       expires_at, refresh_expires_at, family_id, family_expires_at, revoked_at, created_at
		FROM citadel.oauth_tokens
		WHERE refresh_token_hash = $1 AND app_id = $2
		FOR UPDATE
	`, refreshHash, appID).Scan(
		&t.ID, &t.UserID, &t.AppID, &t.AccessTokenHash, &storedRefresh,
		&t.Scopes, &t.ExpiresAt, &t.RefreshExpiresAt, &t.FamilyID, &t.FamilyExpiresAt, &t.RevokedAt, &t.CreatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if storedRefresh != nil {
		t.RefreshTokenHash = *storedRefresh
	}
	if t.Scopes == nil {
		t.Scopes = []string{}
	}

	// Reuse detection: a previously revoked/rotated refresh token was presented again.
	// Revoke the entire token family (or all active tokens for this user+app on legacy rows).
	if t.RevokedAt != nil {
		if t.FamilyID != nil {
			if _, err := tx.Exec(ctx, `
				UPDATE citadel.oauth_tokens
				SET revoked_at = COALESCE(revoked_at, $2)
				WHERE family_id = $1 AND revoked_at IS NULL
			`, *t.FamilyID, nowUTC); err != nil {
				return nil, err
			}
		} else {
			if _, err := tx.Exec(ctx, `
				UPDATE citadel.oauth_tokens
				SET revoked_at = COALESCE(revoked_at, $3)
				WHERE user_id = $1 AND app_id = $2 AND revoked_at IS NULL
			`, t.UserID, t.AppID, nowUTC); err != nil {
				return nil, err
			}
		}
		if err := tx.Commit(ctx); err != nil {
			return nil, err
		}
		return &t, ErrRefreshTokenReused
	}

	if (t.RefreshExpiresAt != nil && !t.RefreshExpiresAt.After(nowUTC)) ||
		(t.FamilyExpiresAt != nil && !t.FamilyExpiresAt.After(nowUTC)) {
		return nil, nil
	}

	if _, err := tx.Exec(ctx, `
		UPDATE citadel.oauth_tokens SET revoked_at = $2 WHERE id = $1
	`, t.ID, nowUTC); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	t.RevokedAt = &nowUTC
	return &t, nil
}

func (p *PostgresStore) RevokeOAuthToken(ctx context.Context, id uuid.UUID, revokedAt time.Time) error {
	_, err := p.pool.Exec(ctx, `UPDATE citadel.oauth_tokens SET revoked_at = $1 WHERE id = $2`, revokedAt.UTC(), id)
	return err
}

func (p *PostgresStore) RevokeOAuthTokensByUser(ctx context.Context, userID uuid.UUID, revokedAt time.Time) error {
	_, err := p.pool.Exec(ctx, `UPDATE citadel.oauth_tokens SET revoked_at = $1 WHERE user_id = $2 AND revoked_at IS NULL`, revokedAt.UTC(), userID)
	return err
}

func (p *PostgresStore) CleanupExpired(ctx context.Context, now time.Time) error {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	cutoffDay := now.Add(-24 * time.Hour)
	cutoffWeek := now.Add(-7 * 24 * time.Hour)
	cutoffMonth := now.Add(-30 * 24 * time.Hour)
	cutoffAudit := now.Add(-180 * 24 * time.Hour)

	if _, err := p.pool.Exec(ctx, `DELETE FROM citadel.sessions WHERE expires_at < $1`, now); err != nil {
		return err
	}
	if _, err := p.pool.Exec(ctx, `DELETE FROM citadel.oauth_codes WHERE expires_at < $1`, cutoffDay); err != nil {
		return err
	}
	if _, err := p.pool.Exec(ctx, `
		DELETE FROM citadel.oauth_tokens
		WHERE (revoked_at IS NOT NULL AND revoked_at < $1)
		   OR (refresh_expires_at IS NOT NULL AND refresh_expires_at < $1)
		   OR (refresh_expires_at IS NULL AND expires_at < $1)
	`, cutoffWeek); err != nil {
		return err
	}
	if _, err := p.pool.Exec(ctx, `DELETE FROM citadel.email_verification_codes WHERE expires_at < $1`, cutoffDay); err != nil {
		return err
	}
	if _, err := p.pool.Exec(ctx, `
		DELETE FROM citadel.personal_access_tokens
		WHERE (revoked_at IS NOT NULL AND revoked_at < $1)
		   OR (expires_at IS NOT NULL AND expires_at < $1)
	`, cutoffMonth); err != nil {
		return err
	}
	if _, err := p.pool.Exec(ctx, `DELETE FROM citadel.audit_logs WHERE created_at < $1`, cutoffAudit); err != nil {
		return err
	}
	return nil
}

func (p *PostgresStore) CreatePAT(ctx context.Context, pat PersonalAccessToken) error {
	if pat.ID == uuid.Nil {
		pat.ID = uuid.New()
	}
	if pat.CreatedAt.IsZero() {
		pat.CreatedAt = time.Now().UTC()
	}
	if pat.AllowedApps == nil {
		pat.AllowedApps = []string{}
	}
	if pat.Scopes == nil {
		pat.Scopes = []string{}
	}
	_, err := p.pool.Exec(ctx, `
		INSERT INTO citadel.personal_access_tokens (id, user_id, name, token_prefix, token_hash, allowed_apps, scopes, expires_at, last_used_at, revoked_at, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
	`, pat.ID, pat.UserID, pat.Name, pat.TokenPrefix, pat.TokenHash, pat.AllowedApps, pat.Scopes, pat.ExpiresAt, pat.LastUsedAt, pat.RevokedAt, pat.CreatedAt)
	return err
}

func (p *PostgresStore) CreatePATWithLimit(ctx context.Context, pat PersonalAccessToken, maxActive int) error {
	if pat.ID == uuid.Nil {
		pat.ID = uuid.New()
	}
	if pat.CreatedAt.IsZero() {
		pat.CreatedAt = time.Now().UTC()
	}
	if pat.AllowedApps == nil {
		pat.AllowedApps = []string{}
	}
	if pat.Scopes == nil {
		pat.Scopes = []string{}
	}
	tx, err := p.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('pat:' || $1))`, pat.UserID.String()); err != nil {
		return err
	}
	if maxActive > 0 {
		var count int
		if err := tx.QueryRow(ctx, `
			SELECT COUNT(*)::int FROM citadel.personal_access_tokens
			WHERE user_id = $1 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > now())
		`, pat.UserID).Scan(&count); err != nil {
			return err
		}
		if count >= maxActive {
			return ErrLimitReached
		}
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO citadel.personal_access_tokens (id, user_id, name, token_prefix, token_hash, allowed_apps, scopes, expires_at, last_used_at, revoked_at, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
	`, pat.ID, pat.UserID, pat.Name, pat.TokenPrefix, pat.TokenHash, pat.AllowedApps, pat.Scopes, pat.ExpiresAt, pat.LastUsedAt, pat.RevokedAt, pat.CreatedAt); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (p *PostgresStore) GetPATByHash(ctx context.Context, hash string) (*PersonalAccessToken, error) {
	var pat PersonalAccessToken
	err := p.pool.QueryRow(ctx, `
		SELECT id, user_id, name, token_prefix, token_hash, allowed_apps, scopes, expires_at, last_used_at, revoked_at, created_at
		FROM citadel.personal_access_tokens
		WHERE token_hash = $1
	`, hash).Scan(&pat.ID, &pat.UserID, &pat.Name, &pat.TokenPrefix, &pat.TokenHash, &pat.AllowedApps, &pat.Scopes, &pat.ExpiresAt, &pat.LastUsedAt, &pat.RevokedAt, &pat.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &pat, nil
}

func (p *PostgresStore) TouchPAT(ctx context.Context, id uuid.UUID, usedAt time.Time) error {
	_, err := p.pool.Exec(ctx, `UPDATE citadel.personal_access_tokens SET last_used_at = $1 WHERE id = $2`, usedAt.UTC(), id)
	return err
}

func (p *PostgresStore) ListPATsByUser(ctx context.Context, userID uuid.UUID) ([]PersonalAccessToken, error) {
	rows, err := p.pool.Query(ctx, `
		SELECT id, user_id, name, token_prefix, token_hash, allowed_apps, scopes, expires_at, last_used_at, revoked_at, created_at
		FROM citadel.personal_access_tokens
		WHERE user_id = $1
		ORDER BY created_at DESC
	`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []PersonalAccessToken
	for rows.Next() {
		var pat PersonalAccessToken
		if err := rows.Scan(&pat.ID, &pat.UserID, &pat.Name, &pat.TokenPrefix, &pat.TokenHash, &pat.AllowedApps, &pat.Scopes, &pat.ExpiresAt, &pat.LastUsedAt, &pat.RevokedAt, &pat.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, pat)
	}
	return out, rows.Err()
}

func (p *PostgresStore) RevokePAT(ctx context.Context, id, userID uuid.UUID, revokedAt time.Time) error {
	tag, err := p.pool.Exec(ctx, `
		UPDATE citadel.personal_access_tokens
		SET revoked_at = COALESCE(revoked_at, $1)
		WHERE id = $2 AND user_id = $3
	`, revokedAt.UTC(), id, userID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *PostgresStore) RevokePATsByUser(ctx context.Context, userID uuid.UUID, revokedAt time.Time) error {
	_, err := p.pool.Exec(ctx, `
		UPDATE citadel.personal_access_tokens
		SET revoked_at = COALESCE(revoked_at, $1)
		WHERE user_id = $2 AND revoked_at IS NULL
	`, revokedAt.UTC(), userID)
	return err
}

func (p *PostgresStore) CreateAuditLog(ctx context.Context, entry AuditLog) error {
	if entry.ID == uuid.Nil {
		entry.ID = uuid.New()
	}
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = time.Now().UTC()
	}
	meta := entry.Metadata
	if len(meta) == 0 {
		meta = json.RawMessage(`{}`)
	}
	_, err := p.pool.Exec(ctx, `
		INSERT INTO citadel.audit_logs (id, actor_id, actor_email, action, target_app_id, target_user_id, ip_hash, metadata, created_at)
		VALUES ($1, $2, NULLIF($3, ''), $4, NULLIF($5, ''), $6, NULLIF($7, ''), $8::jsonb, $9)
	`, entry.ID, entry.ActorID, entry.ActorEmail, entry.Action, entry.TargetAppID, entry.TargetUserID, entry.IPHash, string(meta), entry.CreatedAt)
	return err
}

func escapeLikePattern(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}

func truncateRunes(s string, max int) string {
	if max <= 0 {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	return string(runes[:max])
}

func (p *PostgresStore) ListAuditLogs(ctx context.Context, q AuditQuery) ([]AuditLog, int, error) {
	limit := q.Limit
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	offset := q.Offset
	if offset < 0 {
		offset = 0
	}

	var conds []string
	var args []any
	addArg := func(val any) string {
		args = append(args, val)
		return fmt.Sprintf("$%d", len(args))
	}

	if a := strings.TrimSpace(q.Action); a != "" {
		conds = append(conds, "action = "+addArg(a))
	}
	if appID := strings.TrimSpace(q.AppID); appID != "" {
		conds = append(conds, "target_app_id = "+addArg(appID))
	}
	if search := truncateRunes(strings.TrimSpace(q.Query), 128); search != "" {
		pat := "%" + escapeLikePattern(search) + "%"
		ph := addArg(pat)
		conds = append(conds, fmt.Sprintf(`(COALESCE(actor_email,'') ILIKE %s ESCAPE '\' OR action ILIKE %s ESCAPE '\' OR COALESCE(target_app_id,'') ILIKE %s ESCAPE '\' OR metadata::text ILIKE %s ESCAPE '\')`, ph, ph, ph, ph))
	}

	where := ""
	if len(conds) > 0 {
		where = "WHERE " + strings.Join(conds, " AND ")
	}

	var total int
	if err := p.pool.QueryRow(ctx, "SELECT COUNT(*)::int FROM citadel.audit_logs "+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	limPh := addArg(limit)
	offPh := addArg(offset)
	rows, err := p.pool.Query(ctx, fmt.Sprintf(`
		SELECT id, actor_id, COALESCE(actor_email, ''), action, COALESCE(target_app_id, ''), target_user_id, COALESCE(ip_hash, ''), metadata, created_at
		FROM citadel.audit_logs
		%s
		ORDER BY created_at DESC
		LIMIT %s OFFSET %s
	`, where, limPh, offPh), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var out []AuditLog
	for rows.Next() {
		var item AuditLog
		if err := rows.Scan(&item.ID, &item.ActorID, &item.ActorEmail, &item.Action, &item.TargetAppID, &item.TargetUserID, &item.IPHash, &item.Metadata, &item.CreatedAt); err != nil {
			return nil, 0, err
		}
		out = append(out, item)
	}
	return out, total, rows.Err()
}

func (p *PostgresStore) IssueEmailVerificationCode(ctx context.Context, rec EmailVerificationCode, resendCooldown time.Duration) (EmailVerificationCode, error) {
	now := time.Now().UTC()
	rec.Email = strings.ToLower(strings.TrimSpace(rec.Email))
	rec.Purpose = strings.TrimSpace(rec.Purpose)
	if rec.ID == uuid.Nil {
		rec.ID = uuid.New()
	}
	if rec.MaxAttempts <= 0 {
		rec.MaxAttempts = 5
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = now
	}

	tx, err := p.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return EmailVerificationCode{}, err
	}
	defer tx.Rollback(ctx)

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, rec.Email+"|"+rec.Purpose); err != nil {
		return EmailVerificationCode{}, err
	}

	if resendCooldown > 0 {
		var latestCreated time.Time
		err := tx.QueryRow(ctx, `
			SELECT created_at
			FROM citadel.email_verification_codes
			WHERE email = $1 AND purpose = $2
			ORDER BY created_at DESC
			LIMIT 1
		`, rec.Email, rec.Purpose).Scan(&latestCreated)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return EmailVerificationCode{}, err
		}
		if err == nil && latestCreated.After(now.Add(-resendCooldown)) {
			return EmailVerificationCode{}, ErrCodeCooldown
		}
	}

	if _, err := tx.Exec(ctx, `
		UPDATE citadel.email_verification_codes
		SET consumed_at = $1
		WHERE email = $2 AND purpose = $3 AND consumed_at IS NULL
	`, now, rec.Email, rec.Purpose); err != nil {
		return EmailVerificationCode{}, err
	}

	if _, err := tx.Exec(ctx, `
		INSERT INTO citadel.email_verification_codes (id, email, purpose, code_hash, attempts, max_attempts, ip_hash, expires_at, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
	`, rec.ID, rec.Email, rec.Purpose, rec.CodeHash, rec.Attempts, rec.MaxAttempts, rec.IPHash, rec.ExpiresAt, rec.CreatedAt); err != nil {
		return EmailVerificationCode{}, err
	}

	if err := tx.Commit(ctx); err != nil {
		return EmailVerificationCode{}, err
	}
	return rec, nil
}

func (p *PostgresStore) VerifyAndConsumeEmailCode(ctx context.Context, email, purpose, codeHash string, now time.Time) error {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	email = strings.ToLower(strings.TrimSpace(email))
	purpose = strings.TrimSpace(purpose)

	tx, err := p.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	var (
		id          uuid.UUID
		storedHash  string
		attempts    int
		maxAttempts int
	)
	err = tx.QueryRow(ctx, `
		SELECT id, code_hash, attempts, max_attempts
		FROM citadel.email_verification_codes
		WHERE email = $1 AND purpose = $2 AND consumed_at IS NULL AND expires_at > $3
		ORDER BY created_at DESC
		LIMIT 1
		FOR UPDATE
	`, email, purpose, now).Scan(&id, &storedHash, &attempts, &maxAttempts)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrInvalidOrExpiredCode
	}
	if err != nil {
		return err
	}
	if attempts >= maxAttempts {
		return ErrInvalidOrExpiredCode
	}

	if subtle.ConstantTimeCompare([]byte(storedHash), []byte(codeHash)) != 1 {
		if _, err := tx.Exec(ctx, `
			UPDATE citadel.email_verification_codes
			SET attempts = attempts + 1,
			    consumed_at = CASE WHEN attempts + 1 >= max_attempts THEN $2 ELSE consumed_at END
			WHERE id = $1
		`, id, now); err != nil {
			return err
		}
		if err := tx.Commit(ctx); err != nil {
			return err
		}
		return ErrInvalidOrExpiredCode
	}

	if _, err := tx.Exec(ctx, `
		UPDATE citadel.email_verification_codes
		SET consumed_at = $2
		WHERE id = $1
	`, id, now); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (p *PostgresStore) GetSystemSetting(ctx context.Context, key string) (string, bool, error) {
	key = strings.TrimSpace(key)
	if key == "" {
		return "", false, nil
	}
	var val string
	err := p.pool.QueryRow(ctx, `
		SELECT value FROM citadel.system_settings WHERE key = $1
	`, key).Scan(&val)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return val, true, nil
}

func (p *PostgresStore) SetSystemSetting(ctx context.Context, key, value string) error {
	key = strings.TrimSpace(key)
	if key == "" {
		return errors.New("setting key is required")
	}
	_, err := p.pool.Exec(ctx, `
		INSERT INTO citadel.system_settings (key, value, updated_at)
		VALUES ($1, $2, now())
		ON CONFLICT (key) DO UPDATE SET
			value = EXCLUDED.value,
			updated_at = now()
	`, key, strings.TrimSpace(value))
	return err
}
