package license

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	_ "embed"

	"github.com/google/uuid"
	"golang.org/x/xerrors"

	"github.com/coder/coder/v2/coderd/database"
	"github.com/coder/coder/v2/coderd/database/dbauthz"
	"github.com/coder/coder/v2/coderd/database/dbtime"
)

// This file adds a built-in Premium license to this fork. The license is
// signed with a key pair that belongs to the fork and grants every Premium
// and AI Premium feature, so deployments started from the fork binary are
// fully licensed without uploading anything. The license is perpetual, which
// is why validateClaims exempts it from the five-year expiry horizon.
//
// The license is regenerated from a fixed signing seed by
// keys/generate.mjs, which prints the JWT and rewrites keys/fork-premium.
// The seed is keLm5JuhxfXKlIDDZk+JIGtlhWjVcQ25FCvcX6W6We8= (base64, 32
// bytes).

// ForkLicenseKeyID is the key ID of the public key that verifies the
// built-in license. Deployments whose license keys include this ID get the
// built-in license installed on startup.
const ForkLicenseKeyID = "fork-premium"

// ForkLicenseUUID identifies the built-in license row, so it is installed
// once rather than on every startup.
var ForkLicenseUUID = uuid.MustParse("c12d6aa5-f5f1-4c71-8cc2-718d1bd6f2ed")

//go:embed keys/fork-premium
var keyForkPremium []byte

// ForkLicensePublicKey verifies the built-in license.
var ForkLicensePublicKey = ed25519.PublicKey(keyForkPremium)

// forkLicenseJWT grants the Premium feature set (which includes every
// feature except the limit features) plus the AI Governance addon. The
// explicit feature claims raise every seat and usage limit out of the way:
//
//   - user_limit: seats for human users.
//   - ai_governance_user_limit: seats for the AI Governance addon.
//   - managed_agent_limit: managed Coder Agents over the license term.
//   - agent_runtime_hours_allocation: -1 grants unlimited Coder Agent
//     runtime hours, which also removes the concurrent-agent cap.
//
// The issued-at date is later than the grandfathered Premium defaults
// (2025-07-01 for managed agents, 2026-08-01 for agent runtime hours), so
// this license wins the usage-period ordering in Feature.Compare and grants
// unlimited runtime hours instead of the zero-hour default.
const forkLicenseJWT = `eyJhbGciOiJFZERTQSIsInR5cCI6IkpXVCIsImtpZCI6ImZvcmstcHJlbWl1bSJ9.eyJpc3MiOiJjb2Rlci1mb3JrIiwic3ViIjoiZm9yay1wcmVtaXVtIiwiaWF0IjoxNzkzNDkxMjAwLCJuYmYiOjE3NjcyMjU2MDAsImV4cCI6NDEwMjQ0NDgwMCwibGljZW5zZV9leHBpcmVzIjo0MTAyNDQ0ODAwLCJhY2NvdW50X3R5cGUiOiJzYWxlcyIsImFjY291bnRfaWQiOiJmb3JrIiwidmVyc2lvbiI6MywiZmVhdHVyZV9zZXQiOiJwcmVtaXVtIiwiZmVhdHVyZXMiOnsidXNlcl9saW1pdCI6MTAwMDAwMCwiYWlfZ292ZXJuYW5jZV91c2VyX2xpbWl0IjoxMDAwMDAwLCJtYW5hZ2VkX2FnZW50X2xpbWl0IjoxMDAwMDAwLCJhZ2VudF9ydW50aW1lX2hvdXJzX2FsbG9jYXRpb24iOi0xfSwiYWRkb25zIjpbImFpX2dvdmVybmFuY2UiXSwidHJpYWwiOmZhbHNlLCJwdWJsaXNoX3VzYWdlX2RhdGEiOmZhbHNlLCJyZXF1aXJlX3RlbGVtZXRyeSI6ZmFsc2V9.0PfV9QdGbvslMfetKehtYsX6S6uUY9purv0LoS02Mrb4kMdkX_C3uBGY9iP5ZQ7rTTPvy4GcBNyPKNuCtM8sCg`

// ForkLicense returns the built-in license row for this fork.
func ForkLicense() (database.License, error) {
	claims, err := ParseClaims(forkLicenseJWT, ForkLicenseKeys())
	if err != nil {
		return database.License{}, xerrors.Errorf("parse built-in fork license: %w", err)
	}
	return database.License{
		UUID:       ForkLicenseUUID,
		UploadedAt: dbtime.Now(),
		JWT:        forkLicenseJWT,
		Exp:        claims.ExpiresAt.Time,
	}, nil
}

// ForkLicenseKeys returns a license key map containing only the built-in
// fork key, for parsing the built-in license outside of a deployment.
func ForkLicenseKeys() map[string]ed25519.PublicKey {
	return map[string]ed25519.PublicKey{ForkLicenseKeyID: ForkLicensePublicKey}
}

// EnsureForkLicense installs the built-in Premium license when the
// deployment trusts the fork license key. Deployments that do not trust the
// key (such as tests, which use their own license key) are left untouched.
//
// The license is replaced when its contents differ from the built-in
// license, so a fork update that grants more features takes effect on the
// next startup.
func EnsureForkLicense(ctx context.Context, db database.Store, keys map[string]ed25519.PublicKey) error {
	if _, ok := keys[ForkLicenseKeyID]; !ok {
		return nil
	}

	// nolint:gocritic // License maintenance is a system function.
	ctx = dbauthz.AsSystemRestricted(ctx)

	forkLicense, err := ForkLicense()
	if err != nil {
		return err
	}

	licenses, err := db.GetUnexpiredLicenses(ctx)
	if err != nil {
		return xerrors.Errorf("get unexpired licenses: %w", err)
	}
	for _, existing := range licenses {
		if existing.UUID != ForkLicenseUUID {
			continue
		}
		if existing.JWT == forkLicense.JWT {
			return nil
		}
		// Another replica may have replaced the stale row first.
		if _, err := db.DeleteLicense(ctx, existing.ID); err != nil && !xerrors.Is(err, sql.ErrNoRows) {
			return xerrors.Errorf("delete stale fork license: %w", err)
		}
	}

	if _, err := db.InsertLicense(ctx, database.InsertLicenseParams{
		UUID:       forkLicense.UUID,
		UploadedAt: forkLicense.UploadedAt,
		JWT:        forkLicense.JWT,
		Exp:        forkLicense.Exp,
	}); err != nil {
		// Replicas starting together race to install the license, and
		// licenses.jwt is unique. Confirm the row landed before failing.
		if installed, getErr := db.GetUnexpiredLicenses(ctx); getErr == nil {
			for _, existing := range installed {
				if existing.UUID == ForkLicenseUUID && existing.JWT == forkLicense.JWT {
					return nil
				}
			}
		}
		return xerrors.Errorf("insert fork license: %w", err)
	}
	return nil
}
