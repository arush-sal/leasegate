package providers_test

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/google/uuid"

	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/providers"
	"github.com/arush-sal/leasegate/internal/providers/mock"
)

// invitedAcceptanceEvidence is the ADR-0014 conformance check for an adapter
// that returns OutcomeInvited: the pending invitation and the edge created by
// accepting it both read back with CreatedByOperation set to the issuing
// APPLY op. Without that evidence LeaseGate never adopts an accepted
// invitation (SEC-003), so the invitation flow cannot work. accept accepts
// the pending invitation on the edge out of band (as the invitee would).
// Phase 4 adapters run this against their sandbox.
func invitedAcceptanceEvidence(ctx context.Context, p providers.Provider, op providers.Operation, accept func(edge string) error) error {
	r, err := p.Apply(ctx, op)
	if err != nil {
		return err
	}
	if r.Outcome != providers.OutcomeInvited || r.InvitationID == "" {
		return fmt.Errorf("apply %+v, want INVITED with an invitation id", r)
	}
	v, err := p.VerifyApply(ctx, op)
	if err != nil {
		return err
	}
	if v.Present || v.Observed.Invitation != r.InvitationID || v.Observed.CreatedByOperation != op.ID {
		return fmt.Errorf("pending readback %+v, want invitation %s attributed to %s", v.Observed, r.InvitationID, op.ID)
	}
	if err := accept(op.Target.EdgeKey); err != nil {
		return err
	}
	if v, err = p.VerifyApply(ctx, op); err != nil {
		return err
	}
	if !v.Present || !v.MatchesExpected || v.Observed.CreatedByOperation != op.ID {
		return fmt.Errorf("accepted readback %+v, want the expected edge attributed to %s", v, op.ID)
	}
	return nil
}

// noEvidence is an adapter that cannot report operation-bound creation evidence.
type noEvidence struct{ providers.Provider }

func (p noEvidence) VerifyApply(ctx context.Context, op providers.Operation) (providers.Verification, error) {
	v, err := p.Provider.VerifyApply(ctx, op)
	v.Observed.CreatedByOperation = uuid.Nil
	return v, err
}

func TestInvitedAcceptanceEvidenceContract(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]struct {
		wrap func(providers.Provider) providers.Provider
		ok   bool
	}{
		"mock conforms":        {func(p providers.Provider) providers.Provider { return p }, true},
		"no creation evidence": {func(p providers.Provider) providers.Provider { return noEvidence{p} }, false},
	} {
		t.Run(name, func(t *testing.T) {
			m := mock.New("")
			m.Outcome(providers.OutcomeInvited)
			op := providers.Operation{ID: uuid.New(), Kind: providers.OpApply, PrincipalID: "u1",
				Target:      providers.Target{Provider: domain.ProviderMock, EdgeKey: "e1", PrincipalID: "u1"},
				Entitlement: domain.Entitlement{Kind: "repo", Permission: "read"}}
			err := invitedAcceptanceEvidence(ctx, c.wrap(m), op, m.Accept)
			if c.ok && err != nil {
				t.Fatal(err)
			}
			if !c.ok && err == nil {
				t.Fatal("adapter without creation evidence passed the contract")
			}
			if errors.Is(err, mock.ErrNoInvitation) {
				t.Fatal(err)
			}
		})
	}
}
