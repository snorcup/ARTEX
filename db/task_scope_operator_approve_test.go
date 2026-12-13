package db

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

// TestApproveTaskScopeMakesProposalEffective is the regression for agent-proposed
// scope being write-only: AddAgentScope stores approved_by_operator=false, so a
// proposal could never become effective and the operator had to retype the value
// in the add box. ApproveTaskScope flips the row, and the row then counts in the
// effective allowlist read (approved_by_operator=true AND expanded=false), which
// is what the scoped asset reads and the sandbox egress reader filter on.
func TestApproveTaskScopeMakesProposalEffective(t *testing.T) {
	d, assets, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })

	task, err := d.CreateTask("scope approve", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })

	stamp := time.Now().UnixNano()
	root := fmt.Sprintf("approve%d.invalid", stamp)
	host := "proposal." + root
	marker := fmt.Sprintf("apprv%d", stamp)
	var assetID int64
	if err := d.QueryRow(`INSERT INTO assets(type,domain,root_domain,page_title,last_seen)
		VALUES ('subdomain',$1,$2,$3,now()) RETURNING id`, host, root, marker).Scan(&assetID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM assets WHERE id=$1`, assetID) })

	// The agent proposes a host mid-task: coverage-only, never effective.
	ts, err := assets.AddAgentScope(task.ID, "subdomain", host, "planner widened scope", "agent")
	if err != nil {
		t.Fatal(err)
	}
	if ts.ApprovedByOperator {
		t.Fatalf("agent row must start unapproved: %+v", ts)
	}
	// The write returns the parsed input; ids come from the list read, which is
	// also what the UI uses to offer the approve button.
	listed, err := assets.ListTaskScope(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	scopeID := int64(0)
	for _, r := range listed {
		if r.Kind == "subdomain" && r.Domain == host {
			scopeID = r.ID
		}
	}
	if scopeID == 0 {
		t.Fatalf("proposed row not stored: %+v", listed)
	}
	if ts.Expanded {
		t.Fatalf("first declared row must not be an expansion: %+v", ts)
	}
	if got, err := assets.GetByIDsInScope(task.ID, []int64{assetID}); err != nil {
		t.Fatal(err)
	} else if len(got) != 0 {
		t.Fatalf("unapproved proposal leaked asset %d into the effective read", assetID)
	}

	// One click: the row flips and becomes effective.
	approved, err := assets.ApproveTaskScope(task.ID, scopeID)
	if err != nil {
		t.Fatalf("ApproveTaskScope: %v", err)
	}
	if !approved.ApprovedByOperator || approved.Expanded || approved.Source != "manual" {
		t.Fatalf("approve did not flip the row as required: %+v", approved)
	}
	if approved.ID != scopeID || approved.Domain != host {
		t.Fatalf("approve returned the wrong row: %+v", approved)
	}
	if got, err := assets.GetByIDsInScope(task.ID, []int64{assetID}); err != nil {
		t.Fatal(err)
	} else if len(got) != 1 || got[0].ID != assetID {
		t.Fatalf("approved row did not appear in the effective allowlist read: %+v", got)
	}

	// Idempotent: approving again succeeds and changes nothing.
	again, err := assets.ApproveTaskScope(task.ID, scopeID)
	if err != nil {
		t.Fatalf("second ApproveTaskScope: %v", err)
	}
	if again.ApprovedByOperator != approved.ApprovedByOperator || again.Source != approved.Source ||
		again.Expanded != approved.Expanded || again.Reason != approved.Reason {
		t.Fatalf("approve is not idempotent: first=%+v second=%+v", approved, again)
	}

	// Unknown sid is not found.
	if _, err := assets.ApproveTaskScope(task.ID, 999999999); !errors.Is(err, ErrScopeRowNotFound) {
		t.Fatalf("unknown sid must be ErrScopeRowNotFound, got %v", err)
	}

	// A row that belongs to another task is a bad request, not a not-found: it
	// exists, and the request named the wrong task.
	other, err := d.CreateTask("scope approve other", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(other.ID)) })
	foreignHost := "other-" + host
	if _, err := assets.AddAgentScope(other.ID, "subdomain", foreignHost, "elsewhere", "agent"); err != nil {
		t.Fatal(err)
	}
	foreignList, err := assets.ListTaskScope(other.ID)
	if err != nil {
		t.Fatal(err)
	}
	foreignID := int64(0)
	for _, r := range foreignList {
		if r.Domain == foreignHost {
			foreignID = r.ID
		}
	}
	if foreignID == 0 {
		t.Fatalf("foreign row not stored: %+v", foreignList)
	}
	if _, err := assets.ApproveTaskScope(task.ID, foreignID); !errors.Is(err, ErrScopeRowForeignTask) {
		t.Fatalf("foreign sid must be ErrScopeRowForeignTask, got %v", err)
	}
	rows, err := assets.ListTaskScope(other.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.ID == foreignID && r.ApprovedByOperator {
			t.Fatalf("a foreign approve flipped another task's row: %+v", r)
		}
	}
}

// TestAgentSubdomainOfApprovedRootAutoApproved pins the suffix rule: a proposal
// that is already inside an operator-approved root needs no second decision
// (EgressPolicy.domainAllowed matches subdomains by suffix), so the write marks it
// approved while keeping source='agent' for provenance. A proposal under an
// unapproved agent root is still a pending ask.
func TestAgentSubdomainOfApprovedRootAutoApproved(t *testing.T) {
	d, assets, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })

	task, err := d.CreateTask("scope suffix approve", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })

	stamp := time.Now().UnixNano()
	root := fmt.Sprintf("approved-root%d.invalid", stamp)
	if grant, err := assets.AddOperatorScope(task.ID, "root_domain", root, "operator grant"); err != nil {
		t.Fatalf("AddOperatorScope: %v", err)
	} else if !grant.ApprovedByOperator {
		t.Fatalf("operator grant not approved: %+v", grant)
	}

	host := "deep.sub." + root
	proposed, err := assets.AddAgentScope(task.ID, "subdomain", host, "planner widened scope", "agent")
	if err != nil {
		t.Fatalf("AddAgentScope: %v", err)
	}
	if !proposed.ApprovedByOperator {
		t.Fatalf("subdomain of an approved root must be approved on write: %+v", proposed)
	}
	if proposed.Expanded {
		t.Fatalf("subdomain of an approved root must not be an expansion: %+v", proposed)
	}
	if proposed.Source != "agent" {
		t.Fatalf("auto-approved proposal must keep source=agent: %+v", proposed)
	}
	rows, err := assets.ListTaskScope(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range rows {
		if r.Domain == host && r.Kind == "subdomain" {
			found = true
			if !r.ApprovedByOperator || r.Expanded || r.Source != "agent" {
				t.Fatalf("stored row lost the auto-approval: %+v", r)
			}
		}
	}
	if !found {
		t.Fatalf("auto-approved proposal not stored: %+v", rows)
	}

	// Control: a proposal under an agent-written (unapproved) root is still a
	// pending ask, because nothing has been granted for that tree yet.
	pendingRoot := fmt.Sprintf("pending-root%d.invalid", stamp)
	if _, err := assets.AddAgentScope(task.ID, "root_domain", pendingRoot, "planner widened root", "agent"); err != nil {
		t.Fatalf("AddAgentScope root: %v", err)
	}
	pending, err := assets.AddAgentScope(task.ID, "subdomain", "x."+pendingRoot, "planner widened scope", "agent")
	if err != nil {
		t.Fatalf("AddAgentScope subdomain: %v", err)
	}
	if pending.ApprovedByOperator {
		t.Fatalf("subdomain of an unapproved agent root must stay pending: %+v", pending)
	}
}
