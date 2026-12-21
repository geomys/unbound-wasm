package unbound

import (
	"context"
	"testing"
	"time"
)

// BenchmarkResolver excludes compilation and the first instantiation. Each
// iteration creates and closes an instance. SignedFull bypasses the template;
// Batch resolves A, TXT and CAA together. RepeatNX queries
// the same missing name twice within one instance. The signed authority runs
// in-process and supplies IPv4 glue only. queries/op counts all exchanges,
// including priming, referrals, and DNSSEC lookups.
func BenchmarkResolver(b *testing.B) {
	for _, mode := range []string{"Instance", "SignedA", "SignedFull", "Batch", "RepeatNX"} {
		b.Run(mode, func(b *testing.B) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			root := newTestRoot(algECDSA256, rootAddr)
			leaf := root.delegate("gotest.", algECDSA256, false, tldAddr).delegate("example.gotest.", algECDSA256, false, leafAddr)
			const name = "www.example.gotest."
			leaf.addA(name, "203.0.114.80")
			leaf.addTXT(name, "hello")
			leaf.addCAA(name, 0, "issue", "ca.example")
			root.buildTree()
			rt, err := NewRuntime(ctx, Config{TrustAnchors: root.trustAnchor(), RootHints: []string{rootAddr.String()}})
			if err != nil {
				b.Fatal(err)
			}
			defer rt.Close(context.Background())
			net := newReplayNet(b, newTestAuthority(b, root))
			net.realTime = true
			rt.replay = net
			newInst := rt.NewInstance
			if mode == "SignedFull" {
				newInst = rt.newFullInstance
			}
			warm, err := newInst(ctx)
			if err != nil {
				b.Fatal(err)
			}
			warm.Close(ctx)
			qs := []Query{{name, TypeA}, {name, TypeTXT}, {name, TypeCAA}}
			b.ReportAllocs()
			for b.Loop() {
				i, err := newInst(ctx)
				if err != nil {
					b.Fatal(err)
				}
				switch mode {
				case "SignedA", "SignedFull":
					r, err := i.Resolve(ctx, name, TypeA)
					if err != nil || !r.Secure || !r.HaveData {
						b.Fatal(r, err)
					}
				case "RepeatNX":
					for range 2 {
						r, err := i.Resolve(ctx, "missing.example.gotest.", TypeCAA)
						if err != nil || !r.Secure || !r.NXDomain {
							b.Fatal(r, err)
						}
					}
				case "Batch":
					rs, err := i.ResolveAll(ctx, qs)
					if err != nil {
						b.Fatal(err)
					}
					for _, r := range rs {
						if !r.Secure || !r.HaveData {
							b.Fatal(r)
						}
					}
				}
				if err := i.Close(ctx); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(net.auth.queryCount)/float64(b.N), "queries/op")
			if rt.zygote != nil {
				b.ReportMetric(float64(len(rt.zygote.image)), "template-B")
			}
		})
	}
}
