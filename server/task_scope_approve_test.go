package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// TestTaskScopeApproveEndpoint is the handler-level regression for the approve
// action: an agent-proposed scope row is write-only until an operator approves it,
// and the only UI writes used to be add and delete. POST .../scope/{sid}/approve
// flips the row (approved_by_operator=true, source='manual') so it appears in the
// effective allowlist read, is idempotent, 404s an unknown sid and 400s a row that
// belongs to another task.
func TestTaskScopeApproveEndpoint(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, "", m.dir, m.dir)
	t.Cleanup(func() { stopTestServer(t, s, cancel) })

	task, err := m.CreateTaskWithOptions("scope approve handler", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	other, err := m.CreateTaskWithOptions("scope approve handler other", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(other.ID, DeleteTaskOptions{}) })

	taskID := mustTaskID(t, task.ID)
	otherID := mustTaskID(t, other.ID)

	// The agent proposes a host during the task: stored, coverage-only.
	if _, err := m.Assets().AddAgentScope(taskID, "subdomain", "approve-handler.invalid", "planner widened scope", "agent"); err != nil {
		t.Fatalf("AddAgentScope: %v", err)
	}
	if _, err := m.Assets().AddAgentScope(otherID, "subdomain", "approve-handler-other.invalid", "elsewhere", "agent"); err != nil {
		t.Fatalf("AddAgentScope other: %v", err)
	}
	scopeID := scopeIDByDomain(t, m, taskID, "approve-handler.invalid")
	otherScopeID := scopeIDByDomain(t, m, otherID, "approve-handler-other.invalid")

	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	h := s.Handler()
	post := func(t *testing.T, tid, sid int64) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost,
			fmt.Sprintf("/api/tasks/%d/scope/%d/approve", tid, sid), nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	decode := func(t *testing.T, rec *httptest.ResponseRecorder) db.TaskScope {
		t.Helper()
		if rec.Code != 200 {
			t.Fatalf("status=%d body=%s, want 200", rec.Code, rec.Body.String())
		}
		var ts db.TaskScope
		if err := json.Unmarshal(rec.Body.Bytes(), &ts); err != nil {
			t.Fatalf("decode: %v body=%s", err, rec.Body.String())
		}
		return ts
	}

	// Approve: the row flips and is returned.
	approved := decode(t, post(t, taskID, scopeID))
	if approved.ID != scopeID || !approved.ApprovedByOperator || approved.Expanded || approved.Source != "manual" {
		t.Fatalf("approve did not flip the row: %+v", approved)
	}
	// Effective allowlist read: the same predicate the sandbox egress reader and
	// the scoped asset reads use.
	var effective int
	if err := m.pg.QueryRow(`SELECT count(*) FROM task_scope WHERE task_id=$1 AND id=$2
		AND approved_by_operator=true AND COALESCE(expanded,false)=false`, taskID, scopeID).Scan(&effective); err != nil {
		t.Fatal(err)
	}
	if effective != 1 {
		t.Fatalf("approved row missing from the effective allowlist read (count=%d)", effective)
	}

	// Idempotent: a second POST succeeds and changes nothing.
	again := decode(t, post(t, taskID, scopeID))
	if again.ApprovedByOperator != approved.ApprovedByOperator || again.Source != approved.Source ||
		again.Expanded != approved.Expanded || again.Reason != approved.Reason || again.ID != approved.ID {
		t.Fatalf("approve is not idempotent: first=%+v second=%+v", approved, again)
	}

	// Unknown sid (a "foreign" id from this task's perspective) is 404.
	if rec := post(t, taskID, 999999999); rec.Code != 404 {
		t.Fatalf("unknown sid status=%d body=%s, want 404", rec.Code, rec.Body.String())
	}

	// A row that exists but belongs to another task is 400, and it stays unapproved.
	if rec := post(t, taskID, otherScopeID); rec.Code != 400 {
		t.Fatalf("other task's sid status=%d body=%s, want 400", rec.Code, rec.Body.String())
	}
	rows, err := m.Assets().ListTaskScope(otherID)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.ID == otherScopeID && r.ApprovedByOperator {
			t.Fatalf("cross-task approve flipped another task's row: %+v", r)
		}
	}

	// The list read the UI consumes now reports the row as approved.
	listed, err := m.Assets().ListTaskScopeWithSources(taskID)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range listed {
		if r.ID == scopeID {
			found = true
			if !r.ApprovedByOperator || r.Expanded {
				t.Fatalf("scope list lost the approval: %+v", r)
			}
		}
	}
	if !found {
		t.Fatalf("approved row missing from the scope list: %+v", listed)
	}
}

// scopeIDByDomain finds the stored row id for a domain, because AddAgentScope
// returns the parsed input rather than the stored row.
func scopeIDByDomain(t *testing.T, m *Manager, taskID int64, domain string) int64 {
	t.Helper()
	rows, err := m.Assets().ListTaskScope(taskID)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.Domain == domain {
			return r.ID
		}
	}
	t.Fatalf("scope row for %q not stored: %+v", domain, rows)
	return 0
}
