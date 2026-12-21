//go:build live

package unbound

import (
	"context"
	"errors"
	"testing"
	"time"
)

// TestLiveDNSSEC is opt-in: it contacts public authoritative servers.
func TestLiveDNSSEC(t *testing.T) {
	rt, err := NewRuntime(t.Context(), Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close(context.Background())
	for _, name := range []string{"example.com.", "dnssec-failed.org."} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			i, err := rt.NewInstance(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer i.Close(context.Background())
			r, err := i.Resolve(ctx, name, TypeA)
			if name == "dnssec-failed.org." {
				var bogus *BogusError
				if !errors.As(err, &bogus) {
					t.Fatalf("want BogusError, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !r.Secure || r.NXDomain || len(r.Addrs()) == 0 {
				t.Fatalf("want secure A data, got %+v", r)
			}
		})
	}
}
