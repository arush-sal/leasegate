package api

import (
	"crypto/sha256"
	"encoding/base64"
	"testing"
)

func TestGitHubStateAndPKCE(t *testing.T) {
	state, verifier, challenge := linkSecrets()
	other, otherVerifier, _ := linkSecrets()
	if state == other || verifier == otherVerifier || state == verifier {
		t.Fatal("state and verifier are not independent")
	}
	for _, v := range []string{state, verifier} {
		b, err := base64.RawURLEncoding.DecodeString(v)
		if err != nil || len(b) != 32 {
			t.Fatalf("invalid random value: length %d %v", len(b), err)
		}
	}
	hash := sha256.Sum256([]byte(verifier))
	if challenge != base64.RawURLEncoding.EncodeToString(hash[:]) {
		t.Fatal("PKCE is not S256")
	}
	if stateHash(state) == state || len(stateHash(state)) != 64 {
		t.Fatal("state hash is not SHA-256")
	}
}
