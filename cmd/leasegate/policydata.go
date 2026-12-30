package main

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/arush-sal/leasegate/internal/audit"
	"github.com/arush-sal/leasegate/internal/config"
	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/policy"
	"github.com/arush-sal/leasegate/internal/storage/postgres"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
	"github.com/arush-sal/leasegate/policies"
)

// loadPolicy loads the embedded bundle with LEASEGATE_POLICY_DATA_FILE merged
// in. The build pins the BUNDLE digest (POLICY_DIGEST); the overlay only
// changes the effective digest.
func loadPolicy(ctx context.Context, cfg config.Config) (*policy.Engine, error) {
	o, err := policy.LoadOverlayFile(cfg.Policy.DataFile)
	if err != nil {
		return nil, err
	}
	e, err := policy.Load(ctx, policies.Bundle, cfg.Policy.EvalTimeout, policy.WithData(o))
	if err != nil {
		return nil, err
	}
	if policyDigest != "none" && e.BundleDigest() != policyDigest {
		return nil, fmt.Errorf("embedded policy digest %s != build digest %s", e.BundleDigest(), policyDigest)
	}
	return e, nil
}

// policyDataFindings checks the approver configuration: global approver
// groups exist, and every overlay group is in LEASEGATE_AUTH_APPROVER_GROUPS
// or _ADMIN_GROUPS (sessions carry only configured groups, so members of any
// other group can never approve). Findings fail production and staging and
// warn in dev.
func policyDataFindings(cfg config.Config, o policy.Overlay) (fails, warns []string) {
	var found []string
	if len(o.ApproverGroups) == 0 {
		found = append(found, "no approver groups configured: set approver_groups in the policy data "+
			"(LEASEGATE_POLICY_DATA_FILE, chart policy.data); requests without a matching specific rule are denied")
	}
	configured := append(append([]string{}, cfg.Auth.ApproverGroups...), cfg.Auth.AdminGroups...)
	if missing := policy.UnconfiguredGroups(o, configured); len(missing) > 0 {
		found = append(found, "policy data approver groups not in LEASEGATE_AUTH_APPROVER_GROUPS or LEASEGATE_AUTH_ADMIN_GROUPS "+
			"(their members can never approve): "+strings.Join(missing, ", "))
	}
	users := append(append([]string{}, cfg.Auth.ApproverUsers...), cfg.Auth.AdminUsers...)
	if missing := policy.UnconfiguredUsers(o, users); len(missing) > 0 {
		found = append(found, "policy data approver users not in LEASEGATE_AUTH_APPROVER_USERS or LEASEGATE_AUTH_ADMIN_USERS "+
			"(without the approver role they can never approve): "+strings.Join(missing, ", "))
	}
	if cfg.Directory.Mode == "none" && o.HasGroups() {
		found = append(found, "policy data names approver groups but LEASEGATE_DIRECTORY_MODE=none cannot verify membership: "+
			strings.Join(o.Groups(), ", "))
	}
	if cfg.Env == config.EnvDev {
		return nil, found
	}
	return found, nil
}

// startPolicy logs the loaded policy's digests and approver findings and
// audits one policy.loaded event for this process start.
func startPolicy(ctx context.Context, cfg config.Config, st *postgres.Store, e *policy.Engine, origin string, log *slog.Logger) {
	log.Info("policy loaded", "bundle_digest", e.BundleDigest(), "effective_digest", e.Digest(), "data_file", cfg.Policy.DataFile)
	fails, warns := policyDataFindings(cfg, e.Overlay())
	for _, f := range append(fails, warns...) {
		log.Warn("policy data: " + f)
	}
	ev := audit.Event{EntityType: "policy", EntityID: uuid.Must(uuid.NewV7()), Action: "policy.loaded",
		ActorKind: domain.ActorSystem, Origin: origin, OccurredAt: time.Now().UTC(),
		After: map[string]any{"bundle_digest": e.BundleDigest(), "effective_digest": e.Digest(), "policy_data": e.Overlay()}}
	if err := st.InTx(ctx, func(ctx context.Context, _ pgx.Tx, q *db.Queries) error {
		_, err := audit.Append(ctx, q, ev)
		return err
	}); err != nil {
		log.Warn("policy loaded audit", "error", err)
	}
}
