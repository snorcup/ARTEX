package sandbox

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// fakeDaemon is a stateful Docker Engine API stub. Unlike fakeDocker (which only
// records calls and fails what a test names), it models containers, network
// endpoints and the name/ID namespaces, so it reproduces the real constraint
// this package's Delete has to respect: Docker refuses to delete a network while
// any container still holds an endpoint on it (HTTP 403 "has active endpoints").
type fakeDaemon struct {
	mu         sync.Mutex
	containers map[string]*fakeDaemonContainer // ID -> container
	names      map[string]string               // name -> ID
	networks   map[string]*fakeDaemonNetwork
	execs      map[string]string // exec ID -> container ID
	calls      []string
	specs      map[string]map[string]any // container name -> latest create payload
	creates    []map[string]any          // every create payload, in order
	failDelete map[string]int            // container name or ID -> status
	nextID     int
}

type fakeDaemonContainer struct {
	id   string
	name string
	nets map[string]string // network name -> IPv4 address
	spec map[string]any
}

type fakeDaemonNetwork struct {
	internal bool
	labels   map[string]string
}

func newFakeDaemon() *fakeDaemon {
	return &fakeDaemon{
		containers: map[string]*fakeDaemonContainer{},
		names:      map[string]string{},
		networks:   map[string]*fakeDaemonNetwork{},
		execs:      map[string]string{},
		specs:      map[string]map[string]any{},
		failDelete: map[string]int{},
	}
}

func (d *fakeDaemon) nextIDLocked(prefix string) string {
	d.nextID++
	return prefix + "-" + itoa(d.nextID)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

// resolve maps a Docker path ID (which may be a name) to a container.
func (d *fakeDaemon) resolveLocked(idOrName string) *fakeDaemonContainer {
	if c, ok := d.containers[idOrName]; ok {
		return c
	}
	if id, ok := d.names[idOrName]; ok {
		return d.containers[id]
	}
	return nil
}

func (d *fakeDaemon) attachLocked(c *fakeDaemonContainer, netName string) {
	if netName == "" {
		return
	}
	if _, ok := d.networks[netName]; !ok {
		return
	}
	if _, ok := c.nets[netName]; ok {
		return
	}
	d.nextID++
	c.nets[netName] = "172.30.0." + itoa(d.nextID)
}

func (d *fakeDaemon) detachLocked(c *fakeDaemonContainer) {
	for netName := range c.nets {
		delete(c.nets, netName)
	}
}

// endpointsLocked reports attached container IDs for a network.
func (d *fakeDaemon) endpointsLocked(netName string) []string {
	var ids []string
	for id, c := range d.containers {
		if _, ok := c.nets[netName]; ok {
			ids = append(ids, id)
		}
	}
	return ids
}

func (d *fakeDaemon) containerNames() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]string, 0, len(d.containers))
	for _, c := range d.containers {
		out = append(out, c.name)
	}
	return out
}

func (d *fakeDaemon) hasNetwork(name string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, ok := d.networks[name]
	return ok
}

func (d *fakeDaemon) networkEndpoints(name string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.endpointsLocked(name))
}

func (d *fakeDaemon) spec(name string) map[string]any {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.specs[name]
}

// workerCreates counts create calls for containers that carry the worker label.
func (d *fakeDaemon) createsForComponent(component string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := 0
	for _, spec := range d.creates {
		if labels, ok := spec["Labels"].(map[string]any); ok {
			if labels[LabelComponent] == component {
				n++
			}
		}
	}
	return n
}

func (d *fakeDaemon) callIndex(prefix string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	for i, c := range d.calls {
		if strings.HasPrefix(c, prefix) {
			return i
		}
	}
	return -1
}

func (d *fakeDaemon) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	d.mu.Lock()
	d.calls = append(d.calls, r.Method+" "+p)
	d.mu.Unlock()

	writeJSON := func(code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		if v != nil {
			_ = json.NewEncoder(w).Encode(v)
		}
	}

	switch {
	case r.Method == http.MethodGet && p == "/_ping":
		w.WriteHeader(http.StatusOK)

	case r.Method == http.MethodPost && p == "/containers/create":
		name := r.URL.Query().Get("name")
		var spec map[string]any
		if err := json.NewDecoder(r.Body).Decode(&spec); err != nil {
			writeJSON(http.StatusBadRequest, map[string]string{"message": "bad spec"})
			return
		}
		d.mu.Lock()
		if _, exists := d.names[name]; exists {
			d.mu.Unlock()
			writeJSON(http.StatusConflict, map[string]string{"message": "name already in use"})
			return
		}
		id := d.nextIDLocked("container")
		c := &fakeDaemonContainer{id: id, name: name, nets: map[string]string{}, spec: spec}
		d.containers[id] = c
		d.names[name] = id
		d.specs[name] = spec
		d.creates = append(d.creates, spec)
		d.mu.Unlock()
		writeJSON(http.StatusCreated, map[string]string{"Id": id})

	case r.Method == http.MethodPost && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/start"):
		id := strings.TrimSuffix(strings.TrimPrefix(p, "/containers/"), "/start")
		d.mu.Lock()
		c := d.resolveLocked(id)
		if c == nil {
			d.mu.Unlock()
			writeJSON(http.StatusNotFound, map[string]string{"message": "no such container"})
			return
		}
		if hc, ok := c.spec["HostConfig"].(map[string]any); ok {
			if mode, ok := hc["NetworkMode"].(string); ok && mode != "" && mode != "default" && mode != "bridge" {
				d.attachLocked(c, mode)
			}
		}
		d.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)

	case r.Method == http.MethodGet && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/json"):
		id := strings.TrimSuffix(strings.TrimPrefix(p, "/containers/"), "/json")
		d.mu.Lock()
		c := d.resolveLocked(id)
		if c == nil {
			d.mu.Unlock()
			writeJSON(http.StatusNotFound, map[string]string{"message": "no such container"})
			return
		}
		nets := map[string]map[string]string{}
		for netName, ip := range c.nets {
			nets[netName] = map[string]string{"IPAddress": ip}
		}
		cid := c.id
		d.mu.Unlock()
		writeJSON(http.StatusOK, map[string]any{
			"Id":              cid,
			"NetworkSettings": map[string]any{"Networks": nets},
		})

	case r.Method == http.MethodPost && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/exec"):
		id := strings.TrimSuffix(strings.TrimPrefix(p, "/containers/"), "/exec")
		d.mu.Lock()
		c := d.resolveLocked(id)
		if c == nil {
			d.mu.Unlock()
			writeJSON(http.StatusNotFound, map[string]string{"message": "no such container"})
			return
		}
		execID := d.nextIDLocked("exec")
		d.execs[execID] = c.id
		d.mu.Unlock()
		writeJSON(http.StatusCreated, map[string]string{"Id": execID})

	case r.Method == http.MethodPost && strings.HasPrefix(p, "/exec/") && strings.HasSuffix(p, "/start"):
		w.WriteHeader(http.StatusOK)

	case r.Method == http.MethodGet && strings.HasPrefix(p, "/exec/") && strings.HasSuffix(p, "/json"):
		writeJSON(http.StatusOK, map[string]int{"ExitCode": 0})

	case r.Method == http.MethodDelete && strings.HasPrefix(p, "/containers/"):
		id := strings.TrimPrefix(p, "/containers/")
		d.mu.Lock()
		c := d.resolveLocked(id)
		if c == nil {
			d.mu.Unlock()
			writeJSON(http.StatusNotFound, map[string]string{"message": "no such container"})
			return
		}
		if code, ok := d.failDelete[c.name]; ok && code >= 300 {
			d.mu.Unlock()
			writeJSON(code, map[string]string{"message": "forced delete failure for " + c.name})
			return
		}
		if code, ok := d.failDelete[c.id]; ok && code >= 300 {
			d.mu.Unlock()
			writeJSON(code, map[string]string{"message": "forced delete failure for " + c.id})
			return
		}
		d.detachLocked(c)
		delete(d.containers, c.id)
		delete(d.names, c.name)
		d.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)

	case r.Method == http.MethodGet && strings.HasPrefix(p, "/networks/"):
		name, err := url.PathUnescape(strings.TrimPrefix(p, "/networks/"))
		if err != nil {
			writeJSON(http.StatusBadRequest, map[string]string{"message": "bad network name"})
			return
		}
		d.mu.Lock()
		n, ok := d.networks[name]
		if !ok {
			d.mu.Unlock()
			writeJSON(http.StatusNotFound, map[string]string{"message": "network " + name + " not found"})
			return
		}
		internal, labels := n.internal, n.labels
		d.mu.Unlock()
		writeJSON(http.StatusOK, map[string]any{"Name": name, "Internal": internal, "Labels": labels})

	case r.Method == http.MethodPost && p == "/networks/create":
		var req struct {
			Name     string            `json:"Name"`
			Internal bool              `json:"Internal"`
			Labels   map[string]string `json:"Labels"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(http.StatusBadRequest, map[string]string{"message": "bad network spec"})
			return
		}
		d.mu.Lock()
		if _, exists := d.networks[req.Name]; exists {
			d.mu.Unlock()
			writeJSON(http.StatusConflict, map[string]string{"message": "network with name " + req.Name + " already exists"})
			return
		}
		d.networks[req.Name] = &fakeDaemonNetwork{internal: req.Internal, labels: req.Labels}
		id := d.nextIDLocked("network")
		d.mu.Unlock()
		writeJSON(http.StatusCreated, map[string]string{"Id": id})

	case r.Method == http.MethodPost && strings.HasPrefix(p, "/networks/") && strings.HasSuffix(p, "/connect"):
		name, err := url.PathUnescape(strings.TrimSuffix(strings.TrimPrefix(p, "/networks/"), "/connect"))
		if err != nil {
			writeJSON(http.StatusBadRequest, map[string]string{"message": "bad network name"})
			return
		}
		var req struct {
			Container string `json:"Container"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(http.StatusBadRequest, map[string]string{"message": "bad connect body"})
			return
		}
		d.mu.Lock()
		c := d.resolveLocked(req.Container)
		_, netOK := d.networks[name]
		if c == nil || !netOK {
			d.mu.Unlock()
			writeJSON(http.StatusNotFound, map[string]string{"message": "no such container or network"})
			return
		}
		if _, already := c.nets[name]; already {
			d.mu.Unlock()
			writeJSON(http.StatusForbidden, map[string]string{"message": "endpoint with name " + c.name + " already exists in network " + name})
			return
		}
		d.attachLocked(c, name)
		d.mu.Unlock()
		w.WriteHeader(http.StatusOK)

	case r.Method == http.MethodDelete && strings.HasPrefix(p, "/networks/"):
		name, err := url.PathUnescape(strings.TrimPrefix(p, "/networks/"))
		if err != nil {
			writeJSON(http.StatusBadRequest, map[string]string{"message": "bad network name"})
			return
		}
		d.mu.Lock()
		if _, ok := d.networks[name]; !ok {
			d.mu.Unlock()
			writeJSON(http.StatusNotFound, map[string]string{"message": "network " + name + " not found"})
			return
		}
		if ids := d.endpointsLocked(name); len(ids) > 0 {
			d.mu.Unlock()
			// Docker's own wording, because the runner's error text is what the
			// control plane surfaces.
			writeJSON(http.StatusForbidden, map[string]string{
				"message": "error while removing network: network " + name + " has active endpoints",
			})
			return
		}
		delete(d.networks, name)
		d.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)

	default:
		writeJSON(http.StatusNotFound, map[string]string{"message": "unsupported: " + r.Method + " " + p})
	}
}

func newFakeDaemonBackend(t *testing.T, d *fakeDaemon) (*DockerBackend, string, string) {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "docker.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: d}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})
	wsRoot := t.TempDir()
	auditRoot := t.TempDir()
	b := NewDockerBackend(DockerConfig{
		SocketPath:        sock,
		WorkspaceRoot:     wsRoot,
		HostWorkspaceRoot: wsRoot,
		AuditRoot:         auditRoot,
		HostAuditRoot:     auditRoot,
		TaskNetPrefix:     "artex-task-",
		EgressNet:         "egress-net",
	})
	return b, wsRoot, auditRoot
}

// TestDeleteRemovesWorkerContainerBeforeNetwork is the regression for the live
// 403: Delete killed the worker's processes, removed the proxy, then asked
// Docker to delete the task network while the still-running worker held an
// endpoint on it. Docker refuses that, the error path returned early, and the
// task stayed in the map with a live worker and no proxy, so the next Exec
// reused the stale worker instead of rebuilding it with the current config.
func TestDeleteRemovesWorkerContainerBeforeNetwork(t *testing.T) {
	d := newFakeDaemon()
	b, wsRoot, _ := newFakeDaemonBackend(t, d)
	ctx := context.Background()

	res, err := b.Exec(ctx, "t1", ExecRequest{
		Argv:         []string{"bash", "-c", "echo hi"},
		Workdir:      "/workspace",
		TimeoutMS:    5000,
		ScopeDomains: []string{"example.com"},
	})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("initial exec: res=%+v err=%v", res, err)
	}

	b.mu.Lock()
	firstWorker := b.tasks["t1"].workerID
	firstProxy := b.tasks["t1"].proxyID
	b.mu.Unlock()
	if firstWorker == "" || firstProxy == "" {
		t.Fatalf("task did not start a worker and proxy: worker=%q proxy=%q", firstWorker, firstProxy)
	}
	if got := d.networkEndpoints("artex-task-t1"); got != 2 {
		t.Fatalf("expected worker and proxy attached to the task network, got %d endpoints", got)
	}

	if err := b.Delete(ctx, "t1"); err != nil {
		t.Fatalf("Delete with a live worker attached: %v", err)
	}

	// Containers and the task network are gone, and the map no longer holds the task.
	for _, name := range d.containerNames() {
		if name == "artex-worker-t1" || name == "artex-egress-t1" {
			t.Fatalf("container %s survived Delete: %v", name, d.containerNames())
		}
	}
	if d.hasNetwork("artex-task-t1") {
		t.Fatalf("task network survived Delete with %d endpoints", d.networkEndpoints("artex-task-t1"))
	}
	if b.WorkerCount() != 0 {
		t.Fatalf("Delete left %d tracked tasks", b.WorkerCount())
	}
	b.mu.Lock()
	_, stillThere := b.tasks["t1"]
	b.mu.Unlock()
	if stillThere {
		t.Fatal("Delete left the task in the map after success")
	}

	// The worker container is removed before the network is asked to go.
	workerIdx := d.callIndex("DELETE /containers/" + firstWorker)
	netIdx := d.callIndex("DELETE /networks/artex-task-t1")
	if workerIdx == -1 || netIdx == -1 || workerIdx > netIdx {
		t.Fatalf("Delete did not remove the worker container before the network: %v", d.calls)
	}

	// The workspace directory is evidence and must survive.
	if _, err := os.Stat(filepath.Join(wsRoot, "t1")); err != nil {
		t.Fatalf("Delete removed the workspace directory: %v", err)
	}

	// A following exec rebuilds the whole task from scratch (worker, proxy,
	// network) with the current config, including the resolver of the new proxy.
	if _, err := b.Exec(ctx, "t1", ExecRequest{
		Argv:         []string{"bash", "-c", "echo again"},
		Workdir:      "/workspace",
		TimeoutMS:    5000,
		ScopeDomains: []string{"example.com"},
	}); err != nil {
		t.Fatalf("exec after delete: %v", err)
	}
	b.mu.Lock()
	tc := b.tasks["t1"]
	b.mu.Unlock()
	if tc == nil || tc.workerID == "" || tc.proxyID == "" {
		t.Fatalf("exec after delete did not rebuild worker and proxy: %+v", tc)
	}
	if tc.workerID == firstWorker {
		t.Fatal("exec after delete reused the deleted worker container")
	}
	if !d.hasNetwork("artex-task-t1") {
		t.Fatal("exec after delete did not recreate the task network")
	}
	if got := d.networkEndpoints("artex-task-t1"); got != 2 {
		t.Fatalf("expected the rebuilt worker and proxy on the task network, got %d endpoints", got)
	}
	spec := d.spec("artex-worker-t1")
	hostCfg, _ := spec["HostConfig"].(map[string]any)
	dns, _ := hostCfg["Dns"].([]any)
	if len(dns) != 1 || dns[0] == "" {
		t.Fatalf("rebuilt worker did not get the egress proxy resolver: HostConfig.Dns=%v", hostCfg["Dns"])
	}
	if dns[0] != tc.dnsAddr {
		t.Fatalf("rebuilt worker resolver %v does not match the recorded proxy address %q", dns[0], tc.dnsAddr)
	}
}

// TestDeleteFailureLeavesNoReusableTaskEntry: a delete that fails part-way must
// not leave a half-populated entry behind. That entry is what made the next Exec
// treat a live worker as healthy while its proxy was gone, so the worker kept
// its pre-upgrade config.
func TestDeleteFailureLeavesNoReusableTaskEntry(t *testing.T) {
	d := newFakeDaemon()
	b, wsRoot, _ := newFakeDaemonBackend(t, d)
	ctx := context.Background()

	if _, err := b.Exec(ctx, "t1", ExecRequest{
		Argv:      []string{"bash", "-c", "echo hi"},
		Workdir:   "/workspace",
		TimeoutMS: 5000,
	}); err != nil {
		t.Fatalf("initial exec: %v", err)
	}
	b.mu.Lock()
	firstWorker := b.tasks["t1"].workerID
	b.mu.Unlock()

	// The proxy refuses to go, so the delete is a partial removal: the worker is
	// already gone and the network may or may not be.
	d.mu.Lock()
	d.failDelete["artex-egress-t1"] = http.StatusInternalServerError
	d.mu.Unlock()

	if err := b.Delete(ctx, "t1"); err == nil {
		t.Fatal("Delete reported success although the proxy container could not be removed")
	}

	b.mu.Lock()
	_, stillThere := b.tasks["t1"]
	b.mu.Unlock()
	if stillThere {
		t.Fatal("Delete kept a half-deleted task entry, so the next exec would skip rebuilding the worker")
	}
	if _, err := os.Stat(filepath.Join(wsRoot, "t1")); err != nil {
		t.Fatalf("failed Delete removed the workspace directory: %v", err)
	}

	// Recover the proxy's forced delete failure and exec: the leftovers are
	// force-removed by name and worker, proxy and network are rebuilt.
	d.mu.Lock()
	delete(d.failDelete, "artex-egress-t1")
	d.mu.Unlock()

	if _, err := b.Exec(ctx, "t1", ExecRequest{
		Argv:      []string{"bash", "-c", "echo recovered"},
		Workdir:   "/workspace",
		TimeoutMS: 5000,
	}); err != nil {
		t.Fatalf("exec after a partially failed delete: %v", err)
	}
	b.mu.Lock()
	tc := b.tasks["t1"]
	b.mu.Unlock()
	if tc == nil || tc.workerID == "" || tc.proxyID == "" {
		t.Fatalf("exec after a failed delete did not rebuild worker and proxy: %+v", tc)
	}
	if tc.workerID == firstWorker {
		t.Fatal("exec after a failed delete reused the stale worker")
	}
	if got := d.createsForComponent(ComponentWorker); got != 2 {
		t.Fatalf("expected the worker to be created twice (initial exec + rebuild), got %d", got)
	}
	if got := d.createsForComponent(ComponentProxy); got != 2 {
		t.Fatalf("expected the proxy to be created twice (initial exec + rebuild), got %d", got)
	}
}
