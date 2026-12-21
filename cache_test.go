package unbound

import (
	"context"
	"encoding/binary"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Use the replay clock and count requests at the authoritative server. A
// cached answer should still carry its DNSSEC status and a decreasing TTL.
func TestInstanceCache(t *testing.T) {
	const name = "www.example.gotest."
	e := newTestEnv(t, algECDSA256, func(e *testEnv) {
		e.leaf.add("zero.example.gotest.", TypeA, 0, []byte{203, 0, 114, 80})
		e.leaf.add("short.example.gotest.", TypeA, 5, []byte{203, 0, 114, 80})
	})
	newInst := func() *Instance {
		i, err := e.rt.NewInstance(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { i.Close(context.Background()) })
		return i
	}
	// Two instances on the same runtime must not share cache entries.
	first, other := newInst(), newInst()
	for _, tc := range []struct {
		label    string
		q        Query
		data, nx bool
	}{
		{"positive", Query{name, TypeA}, true, false},
		{"nodata", Query{name, TypeAAAA}, false, false},
		{"nxdomain", Query{"missing.example.gotest.", TypeA}, false, true},
	} {
		t.Run(tc.label, func(t *testing.T) {
			check := func(i *Instance, fetched bool, ttl uint32) {
				t.Helper()
				r := checkFetch(t, e, i, tc.q, fetched)
				if !r.Secure || r.HaveData != tc.data || r.NXDomain != tc.nx {
					t.Fatalf("Secure=%v HaveData=%v NXDomain=%v", r.Secure, r.HaveData, r.NXDomain)
				}
				var msg dnsmessage.Message
				if err := msg.Unpack(r.AnswerPacket); err != nil {
					t.Fatal(err)
				}
				records, typ := msg.Answers, dnsmessage.TypeA
				if !tc.data {
					records, typ = msg.Authorities, dnsmessage.TypeSOA
				}
				for _, rr := range records {
					if rr.Header.Type == typ {
						if rr.Header.TTL != ttl {
							t.Fatalf("%s TTL=%d, want %d", typ, rr.Header.TTL, ttl)
						}
						return
					}
				}
				t.Fatalf("missing %s record", typ)
			}
			check(first, true, 60)
			e.net.elapsed += 59 * time.Second
			check(first, false, 1)
			check(other, true, 60)
			e.net.elapsed += 2 * time.Second
			check(first, true, 60)
		})
	}
	zero, short := Query{"zero.example.gotest.", TypeA}, Query{"short.example.gotest.", TypeA}
	checkFetch(t, e, first, zero, true)
	checkFetch(t, e, first, zero, true)
	checkFetch(t, e, first, short, true)
	e.net.elapsed += 4 * time.Second
	checkFetch(t, e, first, short, false)
	e.net.elapsed += 2 * time.Second
	checkFetch(t, e, first, short, true)
}

func checkFetch(t *testing.T, e *testEnv, i *Instance, q Query, want bool) *Result {
	t.Helper()
	start := len(e.auth.queries)
	r, err := resolveDriven(t, e.net, i, q.Name, q.Type)
	if err != nil {
		t.Fatal(err)
	}
	fetched := false
	for _, sent := range e.auth.queries[start:] {
		if sent.qtype == q.Type && sent.qname == q.Name && sent.server == leafAddr {
			fetched = true
		}
	}
	if fetched != want {
		t.Fatalf("%s type %d: fetched=%v, want %v", q.Name, q.Type, fetched, want)
	}
	return r
}

// The SOA MINIMUM can limit a negative response more tightly than either
// the SOA TTL or the configured maximum. It must not be extended to 60s.
func TestNegativeCacheMinimum(t *testing.T) {
	e := newTestEnv(t, algECDSA256, func(e *testEnv) {
		for _, rr := range e.leaf.rrs {
			if rr.typ == typeSOA {
				binary.BigEndian.PutUint32(rr.data[len(rr.data)-4:], 5)
			}
		}
	})
	i, err := e.rt.NewInstance(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer i.Close(t.Context())
	q := Query{"missing.example.gotest.", TypeCAA}
	for _, tc := range []struct {
		elapsed time.Duration
		fetch   bool
	}{{0, true}, {4 * time.Second, false}, {6 * time.Second, true}} {
		e.net.elapsed = tc.elapsed
		r := checkFetch(t, e, i, q, tc.fetch)
		if !r.NXDomain || !r.Secure {
			t.Fatal("want signed NXDOMAIN")
		}
	}
}

func TestBatchPriming(t *testing.T) {
	e := newTestEnv(t, algECDSA256, nil)
	e.net.realTime = true
	i, err := e.rt.NewInstance(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer i.Close(t.Context())
	if len(e.auth.queries) != 0 {
		t.Fatal("instance construction sent queries")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	_, err = i.ResolveAll(ctx, []Query{{"www.example.gotest.", TypeA}, {"www.example.gotest.", TypeTXT}, {"example.gotest.", TypeCAA}})
	if err != nil {
		t.Fatal(err)
	}
	priming := 0
	for _, q := range e.auth.queries {
		if q.qname == "." && q.qtype == typeNS {
			priming++
		}
		if strings.HasPrefix(q.qname, "_ta-") || q.qtype == TypeAAAA {
			t.Errorf("unnecessary query: %s %d", q.qname, q.qtype)
		}
	}
	if priming != 1 {
		t.Fatalf("got %d priming queries, want one", priming)
	}
}

// With no usable glue, resolving a nameserver address is necessary rather
// than speculative. The leaf's NS is in the parent and has only an A record.
func TestOnDemandNameserverAddress(t *testing.T) {
	const ns = "alias-ns.gotest."
	e := newTestEnv(t, algECDSA256, func(e *testEnv) {
		e.tld.addA(ns, leafAddr.String())
		for n, rr := range e.tld.rrs {
			if rr.owner == e.leaf.name && rr.typ == typeNS {
				e.tld.rrs[n].data = packName(ns)
			}
		}
	})
	e.auth.intercept = func(q parsedQuery, reply []byte) []delivery {
		if q.server == tldAddr && strings.HasSuffix(q.qname, e.leaf.name) && q.qtype != typeDS {
			resp := answerZone(e.tld, q.qname, q.qtype)
			resp.additional = nil
			reply = encodeReply(q, resp)
		}
		return []delivery{{pkt: reply}}
	}
	r, err := e.resolve("www.example.gotest.", TypeA)
	if err != nil {
		t.Fatal(err)
	}
	if !r.Secure || len(r.Addrs()) != 2 {
		t.Fatal("expected secure answer")
	}
	for _, q := range e.auth.queries {
		if q.qname == ns && q.qtype == TypeA && q.server == tldAddr {
			return
		}
	}
	t.Fatal("missing on-demand NS address lookup")
}
