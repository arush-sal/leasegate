package devfakes_test

import (
	"testing"

	"github.com/arush-sal/leasegate/internal/api"
	"github.com/arush-sal/leasegate/internal/devfakes"
)

// Dex's documented example: static user 08a8684b-... on the "local" connector.
func TestDexSubject(t *testing.T) {
	if got := devfakes.DexSubject("08a8684b-db88-4b73-90a9-3cd1661f5466", "local"); got != "CiQwOGE4Njg0Yi1kYjg4LTRiNzMtOTBhOS0zY2QxNjYxZjU0NjYSBWxvY2Fs" {
		t.Fatalf("subject %s", got)
	}
}

func TestCatalogLoads(t *testing.T) {
	items, err := api.LoadCatalog(devfakes.CatalogFS)
	if err != nil || len(items) == 0 {
		t.Fatalf("dev catalog: %d items, %v", len(items), err)
	}
}

func TestStartIsDeterministic(t *testing.T) {
	a, err := devfakes.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := devfakes.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if a.OrgID != b.OrgID || a.IAM.Policy("arn:aws:iam::"+devfakes.Account+":policy/DevReadOnly").ID !=
		b.IAM.Policy("arn:aws:iam::"+devfakes.Account+":policy/DevReadOnly").ID {
		t.Fatal("fake ids differ between starts; seeded mappings would not match after a restart")
	}
}
