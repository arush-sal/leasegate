package api

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/guard"
	"github.com/arush-sal/leasegate/internal/policy"
)

// codeInternal is the one code outside the spec 10 taxonomy (ADR-0009).
const codeInternal domain.ErrorCode = "INTERNAL_ERROR"

// apiError is an error with its HTTP status and taxonomy code fixed.
type apiError struct {
	status int
	code   domain.ErrorCode
	msg    string
}

func (e *apiError) Error() string { return string(e.code) + ": " + e.msg }

func errf(status int, code domain.ErrorCode, format string, args ...any) *apiError {
	return &apiError{status, code, fmt.Sprintf(format, args...)}
}

var errIdempotencyConflict = errf(http.StatusConflict, domain.ErrCodeIdempotencyConflict,
	"Idempotency-Key was already used with a different request")

// classify maps authorization and store errors (possibly joined) to the
// taxonomy, most specific first: ownership facts beat policy outcomes, and a
// caller error beats a generic policy deny.
func classify(err error) (int, domain.ErrorCode) {
	var ae *apiError
	is := func(targets ...error) bool {
		for _, t := range targets {
			if errors.Is(err, t) {
				return true
			}
		}
		return false
	}
	switch {
	case errors.As(err, &ae):
		return ae.status, ae.code
	case is(guard.ErrProtectedTerraform):
		return http.StatusForbidden, domain.ErrCodeProtectedTerraform
	case is(guard.ErrOwnershipUnknown, guard.ErrEvidenceStale, guard.ErrScopeMismatch):
		return http.StatusForbidden, domain.ErrCodeOwnershipUnknown
	case is(guard.ErrEdgeExists):
		return http.StatusConflict, domain.ErrCodeAlreadyHasAccess
	case is(guard.ErrUnsafeRevocation):
		return http.StatusConflict, domain.ErrCodeRevokeUnsafe
	case is(policy.ErrPolicyError):
		return http.StatusServiceUnavailable, domain.ErrCodePolicyEvaluationError
	case is(policy.ErrRoleStale, policy.ErrSelfApproval, policy.ErrOnBehalfRequiresAdmin, guard.ErrAdminRequired):
		return http.StatusForbidden, domain.ErrCodeNotAuthorized
	case is(policy.ErrInvalidRequest, guard.ErrReasonRequired, guard.ErrInvalidOperation):
		return http.StatusBadRequest, domain.ErrCodeInvalidRequest
	case is(policy.ErrPolicyDenied, policy.ErrDurationExceedsPolicy, guard.ErrEmergencyCap):
		return http.StatusForbidden, domain.ErrCodePolicyDenied
	case is(domain.ErrNotFound, pgx.ErrNoRows):
		return http.StatusNotFound, domain.ErrCodeNotFound
	case is(domain.ErrConcurrentStateChanged, domain.ErrIllegalTransition):
		return http.StatusConflict, domain.ErrCodeConcurrentStateChanged
	}
	return http.StatusInternalServerError, codeInternal
}

type errorBody struct {
	Code          domain.ErrorCode `json:"code"`
	Message       string           `json:"message"`
	CorrelationID string           `json:"correlation_id,omitempty"`
}

// publicMessage is the fixed client text per code. Guard, policy and store
// errors carry canonical keys and internal wording: the client gets only the
// code and this text; the detail stays in the denial audit (T-28) and, for a
// server fault, the server log.
var publicMessage = map[domain.ErrorCode]string{
	domain.ErrCodeProtectedTerraform:     "the target is Terraform-managed and cannot be changed",
	domain.ErrCodeOwnershipUnknown:       "ownership of the target could not be verified",
	domain.ErrCodeAlreadyHasAccess:       "the access already exists",
	domain.ErrCodeRevokeUnsafe:           "the access is not a revocable LeaseGate grant",
	domain.ErrCodePolicyEvaluationError:  "policy evaluation failed",
	domain.ErrCodeNotAuthorized:          "not authorized",
	domain.ErrCodeInvalidRequest:         "invalid request",
	domain.ErrCodePolicyDenied:           "denied by policy",
	domain.ErrCodeNotFound:               "not found",
	domain.ErrCodeConcurrentStateChanged: "the state changed; reload and retry",
	codeInternal:                         "internal error",
}

func (s *server) fail(w http.ResponseWriter, r *http.Request, err error) {
	status, code := classify(err)
	ctx := r.Context()
	msg := publicMessage[code]
	var ae *apiError
	switch {
	case status == http.StatusInternalServerError:
		s.d.Logger.ErrorContext(ctx, "api: internal error", "error_class", errClass(err), "correlation_id", correlationID(ctx),
			"method", r.Method, "path", r.URL.Path)
		msg = publicMessage[codeInternal]
	case errors.As(err, &ae): // built by the API from caller input; safe as is
		msg = ae.msg
	default:
		s.d.Logger.InfoContext(ctx, "api: request refused", "code", code, "correlation_id", correlationID(ctx),
			"method", r.Method, "path", r.URL.Path)
	}
	writeJSON(w, status, errorBody{code, msg, correlationID(ctx)})
}

// errClass names the root cause's Go type. Wrapped text can carry canonical keys and driver detail, so logs
// get the class and the correlation id only.
func errClass(err error) string {
	for {
		var next error
		switch u := err.(type) {
		case interface{ Unwrap() []error }:
			if es := u.Unwrap(); len(es) > 0 {
				next = es[0]
			}
		case interface{ Unwrap() error }:
			next = u.Unwrap()
		}
		if next == nil {
			return fmt.Sprintf("%T", err)
		}
		err = next
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v, json.Deterministic(true))
	if err != nil {
		status, b = http.StatusInternalServerError, []byte(`{"code":"INTERNAL_ERROR","message":"encode response"}`)
	}
	writeRaw(w, status, b)
}

func writeRaw(w http.ResponseWriter, status int, b []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(append(b, '\n')) //nolint:gosec // G705: JSON-encoded body, application/json + nosniff, never HTML
}
