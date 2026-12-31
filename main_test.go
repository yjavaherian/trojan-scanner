package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestParseTrojanURL(t *testing.T) {
	tc, err := parseTrojanURL("trojan://secret@192.0.2.1:2083?type=ws&sni=a.example&host=b.example&path=%2Fws&alpn=h2,http/1.1#x")
	if err != nil {
		t.Fatal(err)
	}
	want := trojanConfig{Password: "secret", Server: "192.0.2.1", Port: "2083", SNI: "a.example", Host: "b.example", Path: "/ws"}
	if tc != want {
		t.Fatalf("got %+v, want %+v", tc, want)
	}
	if _, err := parseTrojanURL("trojan://secret@192.0.2.1?type=grpc"); err == nil {
		t.Fatal("expected grpc transport to be rejected")
	}
}

func TestSamplePer24(t *testing.T) {
	prefix := netip.MustParsePrefix("104.16.0.0/22")
	got := expandPrefix(prefix, 2, 7)
	if len(got) != 8 {
		t.Fatalf("got %d addresses, want 8", len(got))
	}
	seen := map[netip.Addr]bool{}
	for _, ip := range got {
		if !prefix.Contains(ip) || seen[ip] {
			t.Fatalf("bad or duplicate address %s", ip)
		}
		seen[ip] = true
	}
}

// serveProbe answers one HTTP request with the first `send` bytes of a body
// declared to be `declared` bytes long, then stalls or closes.
func serveProbe(t *testing.T, declared, send int, stall bool) net.Conn {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() { client.Close(); server.Close() })
	go func() {
		br := bufio.NewReader(server)
		for {
			line, err := br.ReadString('\n')
			if err != nil || line == "\r\n" {
				break
			}
		}
		fmt.Fprintf(server, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n", declared)
		io.WriteString(server, strings.Repeat("x", send))
		if !stall {
			server.Close()
		}
	}()
	return client
}

func TestFetchProbe(t *testing.T) {
	cfg := config{probeHost: "example.com", smallBytes: 100, throughputDuration: 50 * time.Millisecond}
	tests := []struct {
		name         string
		send         int
		stall        bool
		wantErr      bool
		wantMeasured bool
	}{
		{"complete", 1100, false, false, true},
		{"slow throughput is kept", 600, true, false, true},
		{"connection dropped", 600, false, true, false},
		{"small download stalls", 50, true, true, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			var res result
			err := fetchProbe(ctx, serveProbe(t, 1100, tt.send, tt.stall), cfg, 1000, &res)
			if (err != nil) != tt.wantErr || res.SpeedMeasured != tt.wantMeasured {
				t.Fatalf("err=%v measured=%v", err, res.SpeedMeasured)
			}
		})
	}
}

func TestWebSocketRoundTrip(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	wrap := func(c net.Conn) *wsConn { return &wsConn{conn: &timedConn{Conn: c, reader: bufio.NewReader(c)}} }
	sent := strings.Repeat("payload", 10_000)
	go io.WriteString(wrap(a), sent)
	got := make([]byte, len(sent))
	if _, err := io.ReadFull(wrap(b), got); err != nil {
		t.Fatal(err)
	}
	if string(got) != sent {
		t.Fatal("payload changed in transit")
	}
}

func TestStatsScore(t *testing.T) {
	sample := func(ms int, mbps float64) result {
		return result{TCP: time.Duration(ms) * time.Millisecond, ThroughputMbps: mbps, SpeedMeasured: true}
	}
	var steady, flaky stats
	for _, r := range []result{sample(100, 20), sample(100, 22), sample(900, 1)} {
		steady.add(r)
		flaky.add(r)
	}
	flaky.add(result{Error: "timeout"})
	if mbps, n := steady.speed(); mbps != 20 || n != 3 || steady.latency() != 100*time.Millisecond {
		t.Fatalf("medians wrong: mbps=%v n=%d latency=%s", mbps, n, steady.latency())
	}
	if flaky.score() >= steady.score() {
		t.Fatal("failed attempts should lower the score")
	}
}

func TestKeepBestRetainsBaseline(t *testing.T) {
	ip := func(s string) *stats { return &stats{IP: netip.MustParseAddr(s)} }
	list := []*stats{ip("192.0.2.1"), ip("192.0.2.2"), ip("192.0.2.3")}
	got := keepBest(list, 1, list[2].IP)
	if len(got) != 2 || got[0] != list[0] || got[1] != list[2] {
		t.Fatalf("unexpected survivors: %v", addresses(got))
	}
}

func TestRunStageStopsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	ips := expandPrefix(netip.MustParsePrefix("192.0.2.0/24"), 0, 0)
	recorded := 0
	runStage(ctx, "test", ips, 4, func(ip netip.Addr) result { return result{IP: ip} }, func(result) {
		recorded++
		cancel()
	})
	if recorded == 0 || recorded == len(ips) {
		t.Fatalf("recorded %d of %d", recorded, len(ips))
	}
}
