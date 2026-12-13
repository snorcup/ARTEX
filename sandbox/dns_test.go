package sandbox

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// startDNSForTest binds one DNS listener on a free loopback port and serves it
// until the test ends. It returns the "127.0.0.1:port" address to query.
func startDNSForTest(t *testing.T, policy *EgressPolicy, logger *EgressLogger) string {
	t.Helper()
	return startDNSWithPolicyFn(t, func() *EgressPolicy { return policy }, logger)
}

// startDNSWithPolicyFn is startDNSForTest for a caller whose policy can change
// while the listener runs, mirroring the proxy's live scope reload: the handler
// reads the policy per query, exactly as the production listener does.
func startDNSWithPolicyFn(t *testing.T, policyFn func() *EgressPolicy, logger *EgressLogger) string {
	t.Helper()
	pc, ln, err := dnsListen("127.0.0.1:0")
	if err != nil {
		t.Fatalf("dnsListen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	handler := &DNSServer{PolicyFn: policyFn, Logger: logger}
	go func() { done <- serveDNSSockets(ctx, pc, ln, handler) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("serveDNSSockets: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("dns server did not shut down")
		}
	})
	return ln.Addr().String()
}

func stubResolver(t *testing.T, mapping map[string]string) func(context.Context, string) ([]netip.Addr, error) {
	t.Helper()
	return func(_ context.Context, host string) ([]netip.Addr, error) {
		ip, ok := mapping[host]
		if !ok {
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		}
		addr, err := netip.ParseAddr(ip)
		if err != nil {
			return nil, err
		}
		return []netip.Addr{addr}, nil
	}
}

func exchangeDNS(t *testing.T, network, addr, name string, qtype uint16) *dns.Msg {
	t.Helper()
	c := &dns.Client{Net: network, Timeout: 3 * time.Second}
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	resp, _, err := c.Exchange(m, addr)
	if err != nil {
		t.Fatalf("dns exchange over %s for %s: %v", network, name, err)
	}
	return resp
}

// TestEgressDNSAnswersInScopeNames is the resolver half of the worker DNS fix:
// a name the policy allows resolves, over both UDP and TCP, to the same address
// the proxy would dial.
func TestEgressDNSAnswersInScopeNames(t *testing.T) {
	policy, err := NewEgressPolicy("task", []string{"allowed.example"}, nil, nil)
	if err != nil {
		t.Fatalf("NewEgressPolicy: %v", err)
	}
	policy.Resolver = stubResolver(t, map[string]string{
		"allowed.example":     "93.184.216.34",
		"api.allowed.example": "93.184.216.35",
	})
	addr := startDNSForTest(t, policy, nil)

	for _, network := range []string{"udp", "tcp"} {
		resp := exchangeDNS(t, network, addr, "allowed.example", dns.TypeA)
		if resp.Rcode != dns.RcodeSuccess {
			t.Fatalf("%s: rcode = %d, want NOERROR", network, resp.Rcode)
		}
		if len(resp.Answer) != 1 {
			t.Fatalf("%s: %d answers, want 1: %v", network, len(resp.Answer), resp.Answer)
		}
		a, ok := resp.Answer[0].(*dns.A)
		if !ok || a.A.String() != "93.184.216.34" {
			t.Fatalf("%s: answer = %v, want A 93.184.216.34", network, resp.Answer[0])
		}
	}

	// A subdomain of an in-scope domain is in scope too.
	resp := exchangeDNS(t, "udp", addr, "api.allowed.example", dns.TypeA)
	if len(resp.Answer) != 1 {
		t.Fatalf("in-scope subdomain: %d answers, want 1: %v", len(resp.Answer), resp.Answer)
	}
	if a, ok := resp.Answer[0].(*dns.A); !ok || a.A.String() != "93.184.216.35" {
		t.Fatalf("in-scope subdomain answer = %v, want A 93.184.216.35", resp.Answer[0])
	}
}

// TestEgressDNSDeniesOutOfScopeNames proves the resolver never widens what the
// proxy can reach: an out-of-scope name, an in-scope name that resolves only to
// a metadata address, and every name under an empty scope are all NXDOMAIN.
func TestEgressDNSDeniesOutOfScopeNames(t *testing.T) {
	policy, err := NewEgressPolicy("task", []string{"allowed.example"}, nil, nil)
	if err != nil {
		t.Fatalf("NewEgressPolicy: %v", err)
	}
	policy.Resolver = stubResolver(t, map[string]string{
		"allowed.example":      "93.184.216.34",
		"imds.allowed.example": "169.254.169.254",
	})
	addr := startDNSForTest(t, policy, nil)

	resp := exchangeDNS(t, "udp", addr, "www.google.com", dns.TypeA)
	if resp.Rcode != dns.RcodeNameError {
		t.Fatalf("out-of-scope name rcode = %d, want NXDOMAIN", resp.Rcode)
	}
	if len(resp.Answer) != 0 {
		t.Fatalf("out-of-scope name answered: %v", resp.Answer)
	}

	resp = exchangeDNS(t, "udp", addr, "imds.allowed.example", dns.TypeA)
	if resp.Rcode != dns.RcodeNameError || len(resp.Answer) != 0 {
		t.Fatalf("in-scope name resolving to metadata answered: rcode=%d answers=%v", resp.Rcode, resp.Answer)
	}

	empty, err := NewEgressPolicy("task", nil, nil, nil)
	if err != nil {
		t.Fatalf("NewEgressPolicy empty: %v", err)
	}
	empty.Resolver = stubResolver(t, map[string]string{"allowed.example": "93.184.216.34"})
	emptyAddr := startDNSForTest(t, empty, nil)
	for _, network := range []string{"udp", "tcp"} {
		resp = exchangeDNS(t, network, emptyAddr, "allowed.example", dns.TypeA)
		if resp.Rcode != dns.RcodeNameError || len(resp.Answer) != 0 {
			t.Fatalf("empty scope over %s answered: rcode=%d answers=%v", network, resp.Rcode, resp.Answer)
		}
	}
}

// TestEgressDNSLogsDecisions keeps the task ledger honest about resolver use:
// every answer is an allow line with the resolved address, every refusal a deny.
func TestEgressDNSLogsDecisions(t *testing.T) {
	logPath := t.TempDir() + "/egress.jsonl"
	logger := NewEgressLogger("42", logPath, nil)
	defer logger.Close()

	policy, err := NewEgressPolicy("42", []string{"allowed.example"}, nil, logger)
	if err != nil {
		t.Fatalf("NewEgressPolicy: %v", err)
	}
	policy.Resolver = stubResolver(t, map[string]string{"allowed.example": "93.184.216.34"})
	addr := startDNSForTest(t, policy, logger)

	exchangeDNS(t, "udp", addr, "allowed.example", dns.TypeA)
	exchangeDNS(t, "udp", addr, "denied.example", dns.TypeA)

	entries := readEgressLog(t, logPath)
	var allow, deny *EgressLogEntry
	for i := range entries {
		switch entries[i].Host {
		case "allowed.example":
			allow = &entries[i]
		case "denied.example":
			deny = &entries[i]
		}
	}
	if allow == nil || allow.Decision != "allow" || allow.ResolvedIP != "93.184.216.34" || allow.Protocol != "dns" {
		t.Fatalf("in-scope dns allow line missing: %+v", entries)
	}
	if deny == nil || deny.Decision != "deny" || deny.Protocol != "dns" {
		t.Fatalf("out-of-scope dns deny line missing: %+v", entries)
	}
}

// TestEgressDNSFollowsLiveScopeReload pins the resolver against the concurrent
// live-scope-reload path: the listener is handed a policy function, not a fixed
// policy, so a reload in place reaches DNS on the next query instead of only
// the CONNECT and SOCKS5 handlers.
func TestEgressDNSFollowsLiveScopeReload(t *testing.T) {
	allowed, err := NewEgressPolicy("task", []string{"allowed.example"}, nil, nil)
	if err != nil {
		t.Fatalf("NewEgressPolicy allowed: %v", err)
	}
	allowed.Resolver = stubResolver(t, map[string]string{"allowed.example": "93.184.216.34"})

	var mu sync.Mutex
	current := allowed
	addr := startDNSWithPolicyFn(t, func() *EgressPolicy {
		mu.Lock()
		defer mu.Unlock()
		return current
	}, nil)

	resp := exchangeDNS(t, "udp", addr, "allowed.example", dns.TypeA)
	if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
		t.Fatalf("before reload: rcode=%d answers=%v, want NOERROR with 1 answer", resp.Rcode, resp.Answer)
	}

	// The operator removes the approval: the reloaded policy allows nothing.
	empty, err := NewEgressPolicy("task", []string{"other.example"}, nil, nil)
	if err != nil {
		t.Fatalf("NewEgressPolicy reloaded: %v", err)
	}
	empty.Resolver = stubResolver(t, map[string]string{"allowed.example": "93.184.216.34"})
	mu.Lock()
	current = empty
	mu.Unlock()

	for _, network := range []string{"udp", "tcp"} {
		resp = exchangeDNS(t, network, addr, "allowed.example", dns.TypeA)
		if resp.Rcode != dns.RcodeNameError || len(resp.Answer) != 0 {
			t.Fatalf("after reload over %s: rcode=%d answers=%v, want NXDOMAIN and no answer", network, resp.Rcode, resp.Answer)
		}
	}
}

// TestListenAndServeDNSSetupGuards keeps the production constructor honest: a
// missing policy function is refused instead of serving a resolver that can
// never allow anything or, worse, panicking per query.
func TestListenAndServeDNSSetupGuards(t *testing.T) {
	if err := ListenAndServeDNS(context.Background(), "127.0.0.1:0", nil, nil); err == nil {
		t.Fatal("ListenAndServeDNS accepted a nil policy function")
	}
	if err := ListenAndServeDNS(context.Background(), "127.0.0.1:0", func() *EgressPolicy { return nil }, nil); err == nil {
		t.Fatal("ListenAndServeDNS accepted a policy function returning nil")
	}
}

func readEgressLog(t *testing.T, path string) []EgressLogEntry {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read egress log: %v", err)
	}
	var out []EgressLogEntry
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var e EgressLogEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("bad egress log line %q: %v", line, err)
		}
		out = append(out, e)
	}
	return out
}
