package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// ScopeFileName is the per-task egress scope file. The runner rewrites it
// whenever the task's approved scope changes and the egress proxy re-reads it
// in place, so an approval reaches a running task without recreating the
// proxy (and without dropping the task's in-flight tool context).
//
// The file lives in the proxy-only audit directory, which is bind-mounted into
// artex-egress-<id> and is never mounted into the worker: a worker-writable
// scope file would let the sandboxed task grant itself egress and defeat
// default-deny.
const ScopeFileName = "scope.json"

// DefaultScopeReloadInterval is how often artex-egress-proxy stats and re-reads
// its scope file when nothing notifies it of a change.
const DefaultScopeReloadInterval = 2 * time.Second

// ScopeFile is the on-disk shape of a task's effective egress scope. Domains
// and CIDRs use the same shapes EgressPolicy already parses
// (ARTEX_SCOPE_DOMAINS / ARTEX_SCOPE_CIDRS), so the file can carry exactly
// what the policy accepts: domain suffixes and IP/CIDR entries.
type ScopeFile struct {
	TaskID  string   `json:"task_id,omitempty"`
	Domains []string `json:"domains"`
	CIDRs   []string `json:"cidrs"`
	Updated string   `json:"updated,omitempty"`
}

// WriteScopeFile atomically writes the task's effective scope to path. The
// runner calls it at ensureTask and again on every scope change; a rewrite is
// skipped when the persisted scope already matches so the proxy's poll does not
// churn. A partial or torn file can never be observed by the reader because the
// content is renamed over the destination.
func WriteScopeFile(path, taskID string, domains, cidrs []string) error {
	want := ScopeFile{
		TaskID:  taskID,
		Domains: sortedCopy(domains),
		CIDRs:   sortedCopy(cidrs),
		Updated: time.Now().UTC().Format(time.RFC3339Nano),
	}
	if cur, err := ReadScopeFile(path); err == nil && scopeFileSame(cur, want) {
		return nil
	}

	raw, err := json.MarshalIndent(want, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal scope file: %w", err)
	}
	raw = append(raw, '\n')

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o775); err != nil {
		return fmt.Errorf("mkdir scope dir %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp*")
	if err != nil {
		return fmt.Errorf("create temp scope file in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp scope file %s: %w", tmpName, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp scope file %s: %w", tmpName, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp scope file %s: %w", tmpName, err)
	}
	if err := os.Chmod(tmpName, 0o644); err != nil {
		return fmt.Errorf("chmod temp scope file %s: %w", tmpName, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("rename scope file %s: %w", path, err)
	}
	return nil
}

// ReadScopeFile parses a scope file. A missing file, an empty file or invalid
// JSON is an error: callers must keep their current policy rather than
// interpreting it as "no scope" (which would read as a silent widening). A file
// that is not a scope object at all (neither "domains" nor "cidrs") is also an
// error, so a damaged or foreign file cannot narrow or widen the policy. An
// explicitly empty list is a real scope and is honoured.
func ReadScopeFile(path string) (ScopeFile, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ScopeFile{}, err
	}
	if strings.TrimSpace(string(raw)) == "" {
		return ScopeFile{}, fmt.Errorf("scope file %s is empty", path)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return ScopeFile{}, fmt.Errorf("scope file %s is not a valid JSON object: %w", path, err)
	}
	_, hasDomains := fields["domains"]
	_, hasCIDRs := fields["cidrs"]
	if !hasDomains && !hasCIDRs {
		return ScopeFile{}, fmt.Errorf("scope file %s has neither domains nor cidrs", path)
	}
	var sf ScopeFile
	if err := json.Unmarshal(raw, &sf); err != nil {
		return ScopeFile{}, fmt.Errorf("scope file %s is not valid JSON: %w", path, err)
	}
	return sf, nil
}

func scopeFileSame(a, b ScopeFile) bool {
	return strings.Join(a.Domains, ",") == strings.Join(b.Domains, ",") &&
		strings.Join(a.CIDRs, ",") == strings.Join(b.CIDRs, ",") &&
		a.TaskID == b.TaskID
}

func sortedCopy(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s != "" {
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func prefixStrings(prefixes []netip.Prefix) []string {
	out := make([]string, 0, len(prefixes))
	for _, p := range prefixes {
		out = append(out, p.String())
	}
	return out
}

// ScopeWatcher holds the EgressPolicy the proxy enforces and swaps it when the
// task's scope file changes. Both the CONNECT handler and the SOCKS handler take
// Current() under a read lock, so a reload is atomic with respect to any
// in-flight decision and never exposes a partially built policy.
type ScopeWatcher struct {
	path   string
	taskID string
	mu     sync.RWMutex
	policy *EgressPolicy
	last   string
}

// NewScopeWatcher binds a watcher to a scope file, starting from the policy
// built from the container environment so an old container without the file
// behaves exactly as before. initial must be non-nil.
func NewScopeWatcher(path string, initial *EgressPolicy) (*ScopeWatcher, error) {
	if initial == nil {
		return nil, errors.New("scope watcher requires an initial policy")
	}
	return &ScopeWatcher{
		path:   path,
		taskID: initial.TaskID,
		policy: initial,
		last:   policyScopeFingerprint(initial),
	}, nil
}

// Path returns the watched scope file path.
func (w *ScopeWatcher) Path() string { return w.path }

// Current returns the policy currently in force. Never nil.
func (w *ScopeWatcher) Current() *EgressPolicy {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.policy
}

// Reload re-reads the scope file and swaps the policy when the file holds a
// valid, different scope. A missing, empty or invalid file (including one for
// another task, or one carrying an unparseable CIDR) changes nothing: the
// previous policy stays in force and default-deny is never widened by a
// damaged file.
func (w *ScopeWatcher) Reload() (bool, error) {
	sf, err := ReadScopeFile(w.path)
	if err != nil {
		return false, err
	}
	if sf.TaskID != "" && w.taskID != "" && sf.TaskID != w.taskID {
		return false, fmt.Errorf("scope file %s belongs to task %q, not %q", w.path, sf.TaskID, w.taskID)
	}
	fp := scopeFingerprint(sf.Domains, sf.CIDRs)

	w.mu.RLock()
	cur := w.policy
	last := w.last
	w.mu.RUnlock()
	if fp == last {
		return false, nil
	}

	next, err := NewEgressPolicy(w.taskID, sf.Domains, sf.CIDRs, cur.Logger)
	if err != nil {
		return false, fmt.Errorf("scope file %s: %w", w.path, err)
	}
	// Carry the transport hooks of the policy being replaced (DNS resolver and
	// dialer are process-level wiring, not scope).
	next.Resolver = cur.Resolver
	next.Dialer = cur.Dialer

	w.mu.Lock()
	w.policy = next
	w.last = fp
	w.mu.Unlock()
	return true, nil
}

// Watch polls the scope file until ctx is done. Polling (rather than fsnotify)
// keeps this dependency-free and works over a read-only bind mount, where
// inotify events for a rename performed by another container are unreliable.
func (w *ScopeWatcher) Watch(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = DefaultScopeReloadInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	var lastErr string
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			changed, err := w.Reload()
			if err != nil {
				// Missing/invalid file: keep the current policy. Log once per
				// distinct message so a broken file cannot spam the log.
				msg := err.Error()
				if msg != lastErr {
					log.Printf("[egress-proxy] scope reload ignored: %v (keeping current policy)", err)
					lastErr = msg
				}
				continue
			}
			lastErr = ""
			if changed {
				pol := w.Current()
				log.Printf("[egress-proxy] scope reloaded from %s: domains=%d cidrs=%d",
					w.path, len(pol.Domains), len(pol.CIDRs))
			}
		}
	}
}

func policyScopeFingerprint(p *EgressPolicy) string {
	if p == nil {
		return ""
	}
	return scopeFingerprint(p.Domains, prefixStrings(p.CIDRs))
}
