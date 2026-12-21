package unbound

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestEgressAllowed(t *testing.T) {
	allowed := []string{
		"8.8.8.8:53",
		"1.1.1.1:53",
		"[2001:503:ba3e::2:30]:53", // a.root-servers.net
		"[2620:fe::fe]:53",
	}
	denied := []string{
		"8.8.8.8:5353", // only port 53
		"8.8.8.8:853",
		"0.0.0.1:53",
		"10.0.0.1:53",
		"100.64.0.1:53", // RFC 6598 shared address space
		"100.127.255.255:53",
		"127.0.0.1:53",
		"127.8.8.8:53",
		"169.254.1.1:53",
		"172.16.0.1:53",
		"192.0.0.1:53",
		"192.0.2.1:53", // TEST-NET-1
		"192.88.99.1:53",
		"192.168.1.1:53",
		"198.18.0.1:53", // benchmarking
		"198.51.100.1:53",
		"203.0.113.1:53",
		"224.0.0.251:53",
		"240.0.0.1:53",
		"255.255.255.255:53",
		"0.0.0.0:53",
		"[::]:53",
		"[::1]:53",
		"[64:ff9b::a00:1]:53",   // NAT64-mapped 10.0.0.1
		"[64:ff9b:1::1]:53",     // local-use NAT64
		"[100::1]:53",           // discard
		"[2001::5]:53",          // Teredo, inside 2001::/23
		"[2001:2::1]:53",        // benchmarking
		"[2001:db8::1]:53",      // documentation
		"[2002:a00:1::1]:53",    // 6to4-mapped 10.0.0.1
		"[3fff::1]:53",          // documentation
		"[5f00::1]:53",          // SRv6 SIDs
		"[fc00::1]:53",          // unique-local
		"[fd00::1]:53",          // unique-local
		"[fe80::1]:53",          // link-local
		"[ff02::fb]:53",         // multicast
		"[::ffff:10.0.0.1]:53",  // 4-in-6 mapped private
		"[::ffff:127.0.0.1]:53", // 4-in-6 mapped loopback
		"[fec0::1]:53",          // deprecated site-local
		"[::10.0.0.1]:53",       // deprecated IPv4-compatible in ::/96
		"[100:0:0:1::1]:53",     // dummy prefix, outside 2000::/3
		"[4000::1]:53",          // reserved by IETF, outside global unicast
		"[8000::1]:53",          // reserved by IETF, outside global unicast
		"[c000::1]:53",          // reserved by IETF, outside global unicast
	}
	for _, s := range allowed {
		if !egressAllowed(netip.MustParseAddrPort(s)) {
			t.Errorf("egressAllowed(%s) = false, want true", s)
		}
	}
	for _, s := range denied {
		if egressAllowed(netip.MustParseAddrPort(s)) {
			t.Errorf("egressAllowed(%s) = true, want false", s)
		}
	}
}

func TestReceiveBudget(t *testing.T) {
	s := newInstanceState(nil)
	defer s.close()
	udp := s.socket(s.sockOpen(4, socketUDP))
	tcp := s.socket(s.sockOpen(4, socketTCP))
	from := netip.MustParseAddrPort("198.41.0.4:53")
	udp.push([]byte("test"), from)
	s.sockClose(udp.id)
	if got := s.queuedBytes.Load(); got != 0 {
		t.Fatalf("after close: %d bytes queued", got)
	}
	// Neither socket alone hits the budget. Reuse an immutable payload so the
	// test doesn't need to allocate the full budget.
	udp = s.socket(s.sockOpen(4, socketUDP))
	pkt := make([]byte, 32<<10)
	for range 128 {
		udp.push(pkt, from)
		tcp.push(pkt, from)
	}
	select {
	case <-s.done:
	default:
		t.Fatal("expected overflow to close instance")
	}
	if s.err != errReceiveQueueOverflow || s.queuedBytes.Load() != 0 {
		t.Fatalf("cause %v, queued bytes %d", s.err, s.queuedBytes.Load())
	}
}

func TestTCPWriteDeadline(t *testing.T) {
	s := newInstanceState(nil)
	defer s.close()
	sock := s.socket(s.sockOpen(4, socketTCP))
	writer, reader := net.Pipe()
	defer reader.Close()
	sock.tcp = writer
	// No reader: a write can only finish when its deadline fires. No packet
	// leaves the process; the public address passes the normal egress check.
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	start := time.Now()
	if got := s.sockSendTo(ctx, sock.id, netip.MustParseAddr("198.41.0.4"), 53, []byte("test")); got != -wasiETIMEDOUT {
		t.Fatalf("write returned %d, want -ETIMEDOUT", got)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("write ignored context deadline")
	}
}

// Exercise the real read loops without sending any guest traffic off-host.
// A short receive discards the rest of a UDP datagram, but must retain the
// TCP backing buffer (and its charge) until the last byte is consumed.
func TestReceiveAccounting(t *testing.T) {
	ctx := t.Context()
	rt, err := NewRuntime(ctx, Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close(context.Background())
	i, err := rt.NewInstance(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer i.Close(context.Background())
	p, err := i.allocWrite(ctx, make([]byte, 4))
	if err != nil {
		t.Fatal(err)
	}
	defer i.free(ctx, p, 4)
	s := i.state
	for _, typ := range []int32{socketUDP, socketTCP} {
		sock := s.socket(s.sockOpen(4, typ))
		var sender net.Conn
		if typ == socketUDP {
			addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
			sock.udp, err = net.ListenUDP("udp4", addr)
			if err != nil {
				t.Fatal(err)
			}
			go sock.readUDP(sock.udp)
			sender, err = net.DialUDP("udp4", nil, sock.udp.LocalAddr().(*net.UDPAddr))
			if err != nil {
				t.Fatal(err)
			}
		} else {
			sock.tcp, sender = net.Pipe()
			go sock.readTCP(sock.tcp)
		}
		defer sender.Close()
		if err := sender.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := sender.Write([]byte("test")); err != nil {
			t.Fatal(err)
		}
		select {
		case ev := <-s.events:
			if ev.sid != sock.id || ev.flags != ioRead {
				t.Fatalf("unexpected event: %+v", ev)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("read timed out")
		}
		before := s.queuedBytes.Load()
		read := func() {
			t.Helper()
			if n := s.sockRecv(i.mod, sock.id, p, 2, false, 0, 0); n != 2 {
				t.Fatalf("read returned %d, want 2", n)
			}
		}
		read()
		if typ == socketTCP {
			if before == 0 || s.queuedBytes.Load() != before {
				t.Fatal("partial stream read released receive budget early")
			}
			read()
		}
		if s.queuedBytes.Load() != 0 {
			t.Fatal("packet still charged after consumption")
		}
		s.sockClose(sock.id)
	}
}
