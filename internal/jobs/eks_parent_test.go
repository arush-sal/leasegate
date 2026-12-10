package jobs

import (
	"testing"

	"github.com/arush-sal/leasegate/internal/providers"
	"github.com/arush-sal/leasegate/internal/providers/eks"
	"github.com/arush-sal/leasegate/internal/storage/postgres/db"
)

func TestProtectedParentNamesTheResource(t *testing.T) {
	k, v := "k", "v"
	row := db.EKSClusterConfigRow{ProtectTagKey: &k, ProtectTagValue: &v}
	cases := map[string]struct {
		attr, want string
	}{
		"cluster": {eks.AttrClusterTags, "cluster"},
		"entry":   {eks.AttrEntryTags, "access entry"},
	}
	for name, c := range cases {
		obs := providers.ObservedState{Attributes: map[string]string{c.attr: `{"k":"v"}`}}
		if got := protectedParent(row, obs); got != c.want {
			t.Errorf("%s: %q", name, got)
		}
	}
	if got := protectedParent(row, providers.ObservedState{Attributes: map[string]string{eks.AttrClusterTags: `{"k":"x"}`}}); got != "" {
		t.Errorf("unprotected: %q", got)
	}
}
