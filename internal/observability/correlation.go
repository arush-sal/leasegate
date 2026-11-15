package observability

import (
	"context"
	"fmt"
	"net/http"
	"regexp"

	"github.com/google/uuid"
)

type correlationKey struct{}

var safeCorrelation = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,64}$`)

// Correlate echoes a safe X-Correlation-ID or mints one (spec 10: correlation ID on every write).
func Correlate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get("X-Correlation-ID")
		if !safeCorrelation.MatchString(id) {
			id = uuid.NewString()
		}
		w.Header().Set("X-Correlation-ID", id)
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), correlationKey{}, id)))
	})
}

// CorrelationID is the request's correlation id ("" outside Correlate).
func CorrelationID(ctx context.Context) string {
	id, _ := ctx.Value(correlationKey{}).(string)
	return id
}

// ErrClass names the root cause's Go type. Wrapped text can carry canonical keys, driver detail or upstream
// response bodies, so logs get the class and the correlation id only.
func ErrClass(err error) string {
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
