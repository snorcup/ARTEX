package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	testReloadInterval = 20 * time.Millisecond
	testReloadWait     = 5 * time.Second
)

// scopeReloadHarness serves a real EgressProxy (HTTP CONNECT + plain HTTP) whose
// policy is watched through a scope file, with a local canary standing in for
// every allowed target so the test needs no network egress.
type scopeReloadHarness struct {
	proxy    *EgressProxy
	watcher  *ScopeWatcher
	scopeURL *url.URL
	client   *http.Client
	logBuf   *bufioSafeBuffer
}

type bufioSafeBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *bufioSafeBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *bufioSafeBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func newScopeReloadHarness(t *testing.T, scopePath string, domains, cidrs []string) *scopeReloadHarness {
	t.Helper()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "CANARY_REACHED")
	}))
	t.Cleanup(upstream.Close)
	upstreamAddr := strings.TrimPrefix(upstream.URL, "http://")

	logBuf := &bufioSafeBuffer{}
	logger := NewEgressLogger("treload", "", logBuf)

	policy, err := NewEgressPolicy("treload", domains, cidrs, logger)
	if err != nil {
		t.Fatalf("NewEgressPolicy: %v", err)
	}
	// Deterministic offline resolver: every allowed host resolves to TEST-NET-3.
	policy.Resolver = func(_ context.Context, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("203.0.113.9")}, nil
	}
	// Pin every dial to the local canary so an allow is observable as HTTP 200.
	policy.Dialer = func(ctx context.Context, network, addr string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, upstreamAddr)
	}

	watcher, err := NewScopeWatcher(scopePath, policy)
	if err != nil {
		t.Fatalf("NewScopeWatcher: %v", err)
	}
	proxy := NewEgressProxy(policy)
	proxy.Scope = watcher

	srv := httptest.NewServer(proxy)
	t.Cleanup(srv.Close)
	proxyURL, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse proxy url: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go watcher.Watch(ctx, testReloadInterval)

	return &scopeReloadHarness{
		proxy:    proxy,
		watcher:  watcher,
		scopeURL: proxyURL,
		logBuf:   logBuf,
		client: &http.Client{
			Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
			Timeout:   5 * time.Second,
		},
	}
}

func (h *scopeReloadHarness) status(t *testing.T, target string) int {
	t.Helper()
	resp, err := h.client.Get(target)
	if err != nil {
		t.Fatalf("GET %s via proxy: %v", target, err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

// waitForStatus polls the proxy until target answers want, proving the running
// proxy applied a scope file change without being restarted.
func (h *scopeReloadHarness) waitForStatus(t *testing.T, target string, want int) {
	t.Helper()
	deadline := time.Now().Add(testReloadWait)
	var last int
	var lastErr error
	for time.Now().Before(deadline) {
		resp, err := h.client.Get(target)
		if err != nil {
			lastErr = err
		} else {
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			last = resp.StatusCode
			if resp.StatusCode == want {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("target %s never reached HTTP %d (last=%d err=%v)", target, want, last, lastErr)
}

// TestEgressProxyReloadsScopeFileWithoutRestart is the Done-when for the
// scope-reload card: an unlisted host is 403, adding it to the scope file makes
// the SAME request 200 on the same running proxy, and removing it returns to 403.
func TestEgressProxyReloadsScopeFileWithoutRestart(t *testing.T) {
	dir := t.TempDir()
	scopePath := filepath.Join(dir, ScopeFileName)
	if err := WriteScopeFile(scopePath, "treload", []string{"seed.example"}, nil); err != nil {
		t.Fatalf("seed scope file: %v", err)
	}

	h := newScopeReloadHarness(t, scopePath, []string{"seed.example"}, nil)
	proxyName := "artex-egress-treload"

	// 1. Unlisted host denied.
	if code := h.status(t, "http://blocked.example/"); code != http.StatusForbidden {
		t.Fatalf("unlisted host: got HTTP %d, want 403", code)
	}

	// 2. Approve the host in the scope file: same request now succeeds on the
	// same proxy instance (no container recreate, no listener restart).
	if err := WriteScopeFile(scopePath, "treload", []string{"seed.example", "blocked.example"}, nil); err != nil {
		t.Fatalf("widen scope file: %v", err)
	}
	h.waitForStatus(t, "http://blocked.example/", http.StatusOK)
	if code := h.status(t, "http://sub.blocked.example/"); code != http.StatusOK {
		t.Fatalf("subdomain of approved host: got HTTP %d, want 200", code)
	}
	if h.proxy.Scope != h.watcher {
		t.Fatalf("%s proxy lost its scope watcher", proxyName)
	}
	// The audit ledger records the allow for the reloaded scope.
	logs := h.logBuf.String()
	if !strings.Contains(logs, `"host":"blocked.example"`) || !strings.Contains(logs, `"decision":"allow"`) {
		t.Fatalf("audit ledger missing allow for blocked.example: %s", logs)
	}

	// 3. Still default-deny for hosts that were never approved.
	if code := h.status(t, "http://never-approved.example/"); code != http.StatusForbidden {
		t.Fatalf("never-approved host: got HTTP %d, want 403", code)
	}

	// 4. Removing the entry returns the same request to 403.
	if err := WriteScopeFile(scopePath, "treload", []string{"seed.example"}, nil); err != nil {
		t.Fatalf("narrow scope file: %v", err)
	}
	h.waitForStatus(t, "http://blocked.example/", http.StatusForbidden)
	if code := h.status(t, "http://seed.example/"); code != http.StatusOK {
		t.Fatalf("remaining approved host: got HTTP %d, want 200", code)
	}
}

// TestEgressProxyScopeFileNarrowsToEmpty proves an approved-and-then-empty scope
// file narrows to deny-all (an empty list is a real scope, not a damaged file).
func TestEgressProxyScopeFileNarrowsToEmpty(t *testing.T) {
	dir := t.TempDir()
	scopePath := filepath.Join(dir, ScopeFileName)
	if err := WriteScopeFile(scopePath, "treload", []string{"seed.example"}, nil); err != nil {
		t.Fatalf("seed scope file: %v", err)
	}
	h := newScopeReloadHarness(t, scopePath, []string{"seed.example"}, nil)
	if code := h.status(t, "http://seed.example/"); code != http.StatusOK {
		t.Fatalf("seed host: got HTTP %d, want 200", code)
	}
	if err := WriteScopeFile(scopePath, "treload", nil, nil); err != nil {
		t.Fatalf("empty scope file: %v", err)
	}
	h.waitForStatus(t, "http://seed.example/", http.StatusForbidden)
}

// TestEgressProxyKeepsPolicyOnDamagedScopeFile proves a missing, empty or
// invalid scope file never changes the policy in force (and never falls open).
func TestEgressProxyKeepsPolicyOnDamagedScopeFile(t *testing.T) {
	dir := t.TempDir()
	scopePath := filepath.Join(dir, ScopeFileName)
	if err := WriteScopeFile(scopePath, "treload", []string{"keep.example"}, nil); err != nil {
		t.Fatalf("seed scope file: %v", err)
	}
	h := newScopeReloadHarness(t, scopePath, []string{"keep.example"}, nil)
	if code := h.status(t, "http://keep.example/"); code != http.StatusOK {
		t.Fatalf("seeded host: got HTTP %d, want 200", code)
	}

	damaged := []struct {
		name    string
		write   func(t *testing.T) error
		alsoCol string // host named only inside the damaged content, must stay denied
	}{
		{
			name: "invalid_json",
			write: func(t *testing.T) error {
				return os.WriteFile(scopePath, []byte(`{"domains":["widen.example",`), 0o644)
			},
			alsoCol: "widen.example",
		},
		{
			name: "empty_file",
			write: func(t *testing.T) error {
				return os.WriteFile(scopePath, []byte("   \n"), 0o644)
			},
		},
		{
			name: "missing_file",
			write: func(t *testing.T) error {
				return os.Remove(scopePath)
			},
		},
		{
			name: "invalid_cidr",
			write: func(t *testing.T) error {
				raw, _ := json.Marshal(ScopeFile{TaskID: "treload", Domains: []string{"widen.example"}, CIDRs: []string{"999.1.1.1/8"}})
				return os.WriteFile(scopePath, raw, 0o644)
			},
			alsoCol: "widen.example",
		},
		{
			name: "other_task",
			write: func(t *testing.T) error {
				raw, _ := json.Marshal(ScopeFile{TaskID: "other-task", Domains: []string{"widen.example"}})
				return os.WriteFile(scopePath, raw, 0o644)
			},
			alsoCol: "widen.example",
		},
		{
			name: "unknown_fields_only",
			write: func(t *testing.T) error {
				return os.WriteFile(scopePath, []byte(`{"scope_domains":["widen.example"]}`), 0o644)
			},
			alsoCol: "widen.example",
		},
	}

	for _, tc := range damaged {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.write(t); err != nil {
				t.Fatalf("%s: prepare damaged scope file: %v", tc.name, err)
			}
			// Give the watcher several poll cycles to (wrongly) apply the file.
			time.Sleep(6 * testReloadInterval)
			if code := h.status(t, "http://keep.example/"); code != http.StatusOK {
				t.Fatalf("%s: previous policy lost for keep.example (HTTP %d)", tc.name, code)
			}
			if tc.alsoCol != "" {
				if code := h.status(t, "http://"+tc.alsoCol+"/"); code != http.StatusForbidden {
					t.Fatalf("%s: damaged file widened egress to %s (HTTP %d)", tc.name, tc.alsoCol, code)
				}
			}
			// Restore the good file for the next subtest.
			if err := WriteScopeFile(scopePath, "treload", []string{"keep.example"}, nil); err != nil {
				t.Fatalf("%s: restore scope file: %v", tc.name, err)
			}
			h.waitForStatus(t, "http://keep.example/", http.StatusOK)
		})
	}
}

// TestEgressProxyScopeFileAppliesToSOCKS5 proves the SOCKS5 handler decides with
// the reloaded policy, not a policy captured at container start.
func TestEgressProxyScopeFileAppliesToSOCKS5(t *testing.T) {
	dir := t.TempDir()
	scopePath := filepath.Join(dir, ScopeFileName)
	if err := WriteScopeFile(scopePath, "treload", []string{"seed.example"}, nil); err != nil {
		t.Fatalf("seed scope file: %v", err)
	}
	h := newScopeReloadHarness(t, scopePath, []string{"seed.example"}, nil)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen socks: %v", err)
	}
	defer ln.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = h.proxy.ServeSOCKS5(ctx, ln) }()

	if code := socksConnect(t, ln.Addr().String(), "blocked.example:80"); code != 0x02 {
		t.Fatalf("before approval: SOCKS5 reply 0x%02x, want 0x02 (not allowed by ruleset)", code)
	}

	if err := WriteScopeFile(scopePath, "treload", []string{"seed.example", "blocked.example"}, nil); err != nil {
		t.Fatalf("widen scope file: %v", err)
	}
	deadline := time.Now().Add(testReloadWait)
	var code byte
	for time.Now().Before(deadline) {
		code = socksConnect(t, ln.Addr().String(), "blocked.example:80")
		if code == 0x00 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if code != 0x00 {
		t.Fatalf("after approval: SOCKS5 reply 0x%02x, want 0x00 (succeeded)", code)
	}

	if err := WriteScopeFile(scopePath, "treload", []string{"seed.example"}, nil); err != nil {
		t.Fatalf("narrow scope file: %v", err)
	}
	deadline = time.Now().Add(testReloadWait)
	for time.Now().Before(deadline) {
		code = socksConnect(t, ln.Addr().String(), "blocked.example:80")
		if code == 0x02 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("after removal: SOCKS5 reply 0x%02x, want 0x02 (denied again)", code)
}

// socksConnect performs a SOCKS5 CONNECT and returns the reply code
// (0x00 succeeded, 0x02 denied by ruleset).
func socksConnect(t *testing.T, addr, target string) byte {
	t.Helper()
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		t.Fatalf("split target: %v", err)
	}
	var port int
	if _, err := fmt.Sscanf(portStr, "%d", &port); err != nil {
		t.Fatalf("parse port: %v", err)
	}
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial socks: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))

	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("greeting: %v", err)
	}
	greet := make([]byte, 2)
	if _, err := io.ReadFull(c, greet); err != nil {
		t.Fatalf("greeting reply: %v", err)
	}
	req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}
	req = append(req, host...)
	req = append(req, byte(port>>8), byte(port&0xff))
	if _, err := c.Write(req); err != nil {
		t.Fatalf("request: %v", err)
	}
	reply := make([]byte, 4)
	if _, err := io.ReadFull(c, reply); err != nil {
		t.Fatalf("reply: %v", err)
	}
	switch reply[3] {
	case 0x01:
		buf := make([]byte, 6)
		_, _ = io.ReadFull(c, buf)
	case 0x04:
		buf := make([]byte, 18)
		_, _ = io.ReadFull(c, buf)
	}
	return reply[1]
}

// TestWriteScopeFileShape checks the persisted shape is what the policy parses,
// that an unchanged scope is not rewritten, and that an emptied scope persists.
func TestWriteScopeFileShape(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ScopeFileName)
	if err := WriteScopeFile(path, "t1", []string{"b.example", " a.example "}, []string{"203.0.113.0/24"}); err != nil {
		t.Fatalf("write: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	var sf ScopeFile
	if err := json.Unmarshal(raw, &sf); err != nil {
		t.Fatalf("scope file is not valid JSON: %v\n%s", err, raw)
	}
	if sf.TaskID != "t1" {
		t.Fatalf("task_id = %q, want t1", sf.TaskID)
	}
	if got, want := strings.Join(sf.Domains, ","), "a.example,b.example"; got != want {
		t.Fatalf("domains = %q, want %q", got, want)
	}
	if got, want := strings.Join(sf.CIDRs, ","), "203.0.113.0/24"; got != want {
		t.Fatalf("cidrs = %q, want %q", got, want)
	}
	// The shapes must be accepted by the policy parser without error.
	if _, err := NewEgressPolicy("t1", sf.Domains, sf.CIDRs, nil); err != nil {
		t.Fatalf("policy rejects persisted scope: %v", err)
	}

	// Unchanged scope: no rewrite (mtime stable, no watcher churn).
	before, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	time.Sleep(10 * time.Millisecond)
	if err := WriteScopeFile(path, "t1", []string{"a.example", "b.example"}, []string{"203.0.113.0/24"}); err != nil {
		t.Fatalf("rewrite: %v", err)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat after: %v", err)
	}
	if !after.ModTime().Equal(before.ModTime()) {
		t.Fatalf("identical scope was rewritten (mtime moved %s -> %s)", before.ModTime(), after.ModTime())
	}

	// Emptied scope must be persisted (it is the operator removing an approval).
	if err := WriteScopeFile(path, "t1", nil, nil); err != nil {
		t.Fatalf("write empty: %v", err)
	}
	sf, err = ReadScopeFile(path)
	if err != nil {
		t.Fatalf("read empty: %v", err)
	}
	if len(sf.Domains) != 0 || len(sf.CIDRs) != 0 {
		t.Fatalf("emptied scope persisted as domains=%v cidrs=%v", sf.Domains, sf.CIDRs)
	}
}

// TestScopeWatcherReloadReportsChange covers the watcher API directly: a valid
// change swaps the policy, a repeat reports no change, and a damaged file
// leaves the previous policy object in force.
func TestScopeWatcherReloadReportsChange(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ScopeFileName)
	initial, err := NewEgressPolicy("t1", []string{"seed.example"}, nil, nil)
	if err != nil {
		t.Fatalf("initial policy: %v", err)
	}
	w, err := NewScopeWatcher(path, initial)
	if err != nil {
		t.Fatalf("watcher: %v", err)
	}
	if w.Current() != initial {
		t.Fatal("watcher did not start from the initial policy")
	}

	// Missing file at start: no change, policy kept.
	if changed, err := w.Reload(); err == nil || changed {
		t.Fatalf("missing file: changed=%v err=%v, want changed=false and an error", changed, err)
	}
	if w.Current() != initial {
		t.Fatal("missing file replaced the policy")
	}

	if err := WriteScopeFile(path, "t1", []string{"seed.example", "added.example"}, nil); err != nil {
		t.Fatalf("write: %v", err)
	}
	changed, err := w.Reload()
	if err != nil || !changed {
		t.Fatalf("valid change: changed=%v err=%v, want true/nil", changed, err)
	}
	if w.Current().domainAllowed("added.example") != true {
		t.Fatal("reloaded policy does not allow the added domain")
	}
	if changed, err := w.Reload(); err != nil || changed {
		t.Fatalf("unchanged file: changed=%v err=%v, want false/nil", changed, err)
	}

	good := w.Current()
	if err := os.WriteFile(path, []byte("not json at all"), 0o644); err != nil {
		t.Fatalf("damage: %v", err)
	}
	if changed, err := w.Reload(); err == nil || changed {
		t.Fatalf("damaged file: changed=%v err=%v, want false and an error", changed, err)
	}
	if w.Current() != good {
		t.Fatal("damaged file replaced the policy")
	}
}

// TestEnsureTaskWritesScopeFileWithoutProxyRecreate proves the runner delivers a
// scope change through the scope file on a running task, and recreates the proxy
// only when the file cannot be written.
func TestEnsureTaskWritesScopeFileWithoutProxyRecreate(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "docker.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen docker stub: %v", err)
	}
	var proxyCreates, workerCreates atomic.Int32
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(p, "/networks/artex-task-"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Internal": true,
				"Labels":   map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "treload"},
			})
		case r.Method == http.MethodGet && strings.HasPrefix(p, "/networks/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"Internal": false, "Labels": map[string]string{}})
		case r.Method == http.MethodPost && p == "/containers/create":
			name := r.URL.Query().Get("name")
			if strings.HasPrefix(name, "artex-proxy-") || strings.HasPrefix(name, "artex-egress-") {
				n := proxyCreates.Add(1)
				_ = json.NewEncoder(w).Encode(map[string]string{"Id": fmt.Sprintf("proxy-%d", n)})
				return
			}
			n := workerCreates.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": fmt.Sprintf("worker-%d", n)})
		case r.Method == http.MethodPost && strings.HasSuffix(p, "/start"):
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusOK)
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})

	ws := t.TempDir()
	au := t.TempDir()
	b := NewDockerBackend(DockerConfig{
		SocketPath:        sock,
		WorkspaceRoot:     ws,
		HostWorkspaceRoot: ws,
		AuditRoot:         au,
		HostAuditRoot:     au,
	})
	scopePath := filepath.Join(au, "treload", ScopeFileName)

	tc, err := b.ensureTask(context.Background(), "treload", []string{"a.example"}, nil)
	if err != nil {
		t.Fatalf("ensureTask (create): %v", err)
	}
	if proxyCreates.Load() != 1 || workerCreates.Load() != 1 {
		t.Fatalf("create: proxyCreates=%d workerCreates=%d, want 1/1", proxyCreates.Load(), workerCreates.Load())
	}
	// taskContainers is shared through the backend map, so snapshot the ID before
	// later calls can mutate it.
	firstProxy := tc.proxyID
	sf, err := ReadScopeFile(scopePath)
	if err != nil {
		t.Fatalf("scope file after create: %v", err)
	}
	if strings.Join(sf.Domains, ",") != "a.example" {
		t.Fatalf("scope file after create = %v, want [a.example]", sf.Domains)
	}

	// A scope change must land in the file and must NOT recreate the proxy.
	tc2, err := b.ensureTask(context.Background(), "treload", []string{"a.example", "b.example"}, nil)
	if err != nil {
		t.Fatalf("ensureTask (widen): %v", err)
	}
	if proxyCreates.Load() != 1 {
		t.Fatalf("widen recreated the proxy (%d proxy creates); the running proxy must reload the file instead", proxyCreates.Load())
	}
	if tc2.proxyID != firstProxy {
		t.Fatalf("widen replaced proxy %q with %q", firstProxy, tc2.proxyID)
	}
	sf, err = ReadScopeFile(scopePath)
	if err != nil {
		t.Fatalf("scope file after widen: %v", err)
	}
	if got := strings.Join(sf.Domains, ","); got != "a.example,b.example" {
		t.Fatalf("scope file after widen = %v, want [a.example b.example]", sf.Domains)
	}

	// Unwritable scope file: the fallback is the old recreate path, so the new
	// scope still reaches the proxy instead of silently doing nothing.
	if err := os.Remove(scopePath); err != nil {
		t.Fatalf("remove scope file: %v", err)
	}
	if err := os.Mkdir(scopePath, 0o755); err != nil {
		t.Fatalf("block scope file: %v", err)
	}
	tc3, err := b.ensureTask(context.Background(), "treload", []string{"a.example", "b.example", "c.example"}, nil)
	if err != nil {
		t.Fatalf("ensureTask (unwritable file): %v", err)
	}
	if proxyCreates.Load() != 2 {
		t.Fatalf("unwritable scope file did not fall back to a proxy recreate (proxyCreates=%d)", proxyCreates.Load())
	}
	if tc3.proxyID == firstProxy {
		t.Fatalf("fallback reused proxy %q, want a fresh container", firstProxy)
	}
}
