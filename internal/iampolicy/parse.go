package iampolicy

import (
	"crypto/sha256"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode"
)

const version = "2012-10-17"

var actionRe = regexp.MustCompile(`^(\*|[A-Za-z0-9-]+:[A-Za-z0-9*?]+)$`)

type rawDoc struct {
	Version   string         `json:"Version"`
	ID        jsontext.Value `json:"Id"`
	Statement jsontext.Value `json:"Statement"`
}

type rawStmt struct {
	Sid          string         `json:"Sid"`
	Effect       string         `json:"Effect"`
	Principal    jsontext.Value `json:"Principal"`
	NotPrincipal jsontext.Value `json:"NotPrincipal"`
	Action       jsontext.Value `json:"Action"`
	NotAction    jsontext.Value `json:"NotAction"`
	Resource     jsontext.Value `json:"Resource"`
	NotResource  jsontext.Value `json:"NotResource"`
	Condition    jsontext.Value `json:"Condition"`
}

// stmt is a parsed statement plus the trust-only principal elements.
type stmt struct {
	Statement
	principal, notPrincipal jsontext.Value
}

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidDocument, fmt.Sprintf(format, a...))
}

func hashOf(s string) string { return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(s))) }

// parse decodes an identity policy (trust false: Principal rejected, Resource
// required) or a role trust policy (trust true: Principal xor NotPrincipal
// required, Resource rejected) and returns its JCS canonical form.
func parse(doc string, trust bool) ([]stmt, string, error) {
	n := 0
	for _, r := range doc {
		if !unicode.IsSpace(r) {
			n++
		}
	}
	if n > MaxDocumentChars {
		return nil, "", invalid("%d non-whitespace characters exceed %d", n, MaxDocumentChars)
	}
	var raw rawDoc
	if err := json.Unmarshal([]byte(doc), &raw, json.RejectUnknownMembers(true)); err != nil {
		return nil, "", invalid("%v", err)
	}
	if raw.Version != version {
		return nil, "", invalid("Version must be %s", version)
	}
	var rawStmts []jsontext.Value
	switch raw.Statement.Kind() {
	case '{':
		rawStmts = []jsontext.Value{raw.Statement}
	case '[':
		if err := json.Unmarshal(raw.Statement, &rawStmts); err != nil {
			return nil, "", invalid("Statement: %v", err)
		}
	}
	if len(rawStmts) == 0 {
		return nil, "", invalid("at least one Statement required")
	}
	out := make([]stmt, 0, len(rawStmts))
	for i, rs := range rawStmts {
		var r rawStmt
		if rs.Kind() != '{' {
			return nil, "", invalid("Statement %d is not an object", i)
		}
		if err := json.Unmarshal(rs, &r, json.RejectUnknownMembers(true)); err != nil {
			return nil, "", invalid("Statement %d: %v", i, err)
		}
		s, err := r.statement(trust)
		if err != nil {
			return nil, "", invalid("Statement %d: %v", i, err)
		}
		out = append(out, s)
	}
	v := jsontext.Value(doc)
	if err := v.Canonicalize(jsontext.CanonicalizeRawInts(false)); err != nil {
		return nil, "", invalid("%v", err)
	}
	return out, string(v), nil
}

func (r rawStmt) statement(trust bool) (stmt, error) {
	s := stmt{Statement: Statement{Sid: r.Sid, Effect: r.Effect}, principal: r.Principal, notPrincipal: r.NotPrincipal}
	if r.Effect != "Allow" && r.Effect != "Deny" {
		return s, errors.New("element Effect must be Allow or Deny")
	}
	var err error
	if s.Actions, s.NotActions, err = either("Action", r.Action, r.NotAction, true); err != nil {
		return s, err
	}
	for _, a := range append(s.Actions, s.NotActions...) {
		if !actionRe.MatchString(a) {
			return s, fmt.Errorf("invalid action %q", a)
		}
	}
	hasPrincipal := len(r.Principal) > 0 || len(r.NotPrincipal) > 0
	switch {
	case !trust && hasPrincipal:
		return s, errors.New("element Principal/NotPrincipal is not allowed in an identity policy")
	case trust && (len(r.Principal) > 0) == (len(r.NotPrincipal) > 0):
		return s, errors.New("exactly one of Principal and NotPrincipal is required")
	case trust && (len(r.Resource) > 0 || len(r.NotResource) > 0):
		return s, errors.New("element Resource is not allowed in a trust policy")
	case !trust:
		if s.Resources, s.NotResources, err = either("Resource", r.Resource, r.NotResource, true); err != nil {
			return s, err
		}
	}
	if len(r.Condition) > 0 {
		if r.Condition.Kind() != '{' {
			return s, errors.New("element Condition must be an object")
		}
		s.HasConditions = true
	}
	return s, nil
}

// either decodes exactly one of name / Not<name> as a string or a non-empty string array.
func either(name string, v, notV jsontext.Value, required bool) ([]string, []string, error) {
	switch {
	case len(v) > 0 && len(notV) > 0:
		return nil, nil, fmt.Errorf("both %s and Not%s", name, name)
	case len(v) > 0:
		l, err := stringList(name, v)
		return l, nil, err
	case len(notV) > 0:
		l, err := stringList("Not"+name, notV)
		return nil, l, err
	case required:
		return nil, nil, fmt.Errorf("%s or Not%s required", name, name)
	}
	return nil, nil, nil
}

func stringList(name string, v jsontext.Value) ([]string, error) {
	var l []string
	switch v.Kind() {
	case '"':
		var s string
		if err := json.Unmarshal(v, &s); err != nil {
			return nil, err
		}
		l = []string{s}
	case '[':
		if err := json.Unmarshal(v, &l); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
	default:
		return nil, fmt.Errorf("%s must be a string or an array of strings", name)
	}
	if len(l) == 0 {
		return nil, fmt.Errorf("%s is empty", name)
	}
	for _, s := range l {
		if strings.TrimSpace(s) == "" {
			return nil, fmt.Errorf("%s has a blank entry", name)
		}
	}
	return l, nil
}

// covers reports that every string matched by glob p is also matched by glob
// q (IAM wildcards: * any run, ? one character). It is sound, not complete:
// false means "not proven", never "proven broader".
func covers(q, p string) bool {
	// dp[i][j]: q[i:] covers p[j:].
	dp := make([][]bool, len(q)+1)
	for i := range dp {
		dp[i] = make([]bool, len(p)+1)
	}
	dp[len(q)][len(p)] = true
	for i := len(q) - 1; i >= 0; i-- {
		for j := len(p); j >= 0; j-- {
			switch {
			case q[i] == '*':
				dp[i][j] = dp[i+1][j] || (j < len(p) && dp[i][j+1])
			case j == len(p):
			case q[i] == '?':
				dp[i][j] = p[j] != '*' && dp[i+1][j+1]
			default:
				dp[i][j] = p[j] == q[i] && dp[i+1][j+1]
			}
		}
	}
	return dp[0][0]
}

func wild(s string) bool { return strings.ContainsAny(s, "*?") }
