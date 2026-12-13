package server

import (
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func scopeHas(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

// TestSandboxCompanyEgressFrozenAtApproval is the regression for
// GHSA-4m9x-c3fg-cwjr: an operator-approved company grant used to expand into
// whatever company_scope and attributed assets contained at run time, so the
// planner's add_company_scope could widen a task's sandbox egress after the
// operator decision. The grant is now frozen at approval; later inventory
// changes need a new operator decision.
func TestSandboxCompanyEgressFrozenAtApproval(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("ARTEX_PG_DSN"))
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN not set")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	as := pg.Assets()

	suffix := strconv.FormatInt(time.Now().UnixNano(), 36)
	approvedDom := "frozen-a-" + suffix + ".test"
	approvedCIDR := "198.51.100.0/24"
	compID, _, _, _, _, err := pg.Companies().CreateCompanyWithScope(
		"FrozenCo-"+suffix, "",
		[]db.ScopeInput{
			{Kind: "domain", Value: approvedDom},
			{Kind: "cidr", Value: approvedCIDR},
		},
		"test fixture",
	)
	if err != nil {
		t.Fatalf("CreateCompanyWithScope: %v", err)
	}

	runInfo := func(t *testing.T, taskID int64) (domains, cidrs []string) {
		t.Helper()
		info := taskSandboxRunInfo(pg, t.TempDir(), strconv.FormatInt(taskID, 10))
		return info.ScopeDomains, info.ScopeCIDRs
	}

	// Operator selects the company at task creation: the snapshot covers what the
	// company owns at that moment.
	task, err := pg.CreateTaskWithOptions("frozen-"+suffix, "goal", db.TaskCreateOptions{CompanyIDs: []int64{compID}})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions: %v", err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	domains, cidrs := runInfo(t, task.ID)
	if !scopeHas(domains, approvedDom) || !scopeHas(cidrs, approvedCIDR) {
		t.Fatalf("approved company grant missing at creation: domains=%v cidrs=%v", domains, cidrs)
	}

	// The planner (prompt-injected or not) widens the company after approval,
	// exactly as add_company_scope does.
	injectedDom := "frozen-b-" + suffix + ".test"
	if added, _, _, errs := pg.Companies().AddScope(compID, []string{injectedDom}, "agent widen after approval"); added != 1 {
		t.Fatalf("agent company scope write: added=%d errs=%v", added, errs)
	}

	domains, cidrs = runInfo(t, task.ID)
	if scopeHas(domains, injectedDom) {
		t.Fatalf("post-approval company write widened the sandbox egress: domains=%v", domains)
	}
	if !scopeHas(domains, approvedDom) || !scopeHas(cidrs, approvedCIDR) {
		t.Fatalf("approved entries disappeared: domains=%v cidrs=%v", domains, cidrs)
	}

	// Re-approving the company is a new operator decision and refreshes the
	// snapshot, so the new inventory is reachable from then on.
	if ts, err := as.AddOperatorScope(task.ID, "company", strconv.FormatInt(compID, 10), "operator re-approval"); err != nil || !ts.ApprovedByOperator {
		t.Fatalf("AddOperatorScope company: ts=%+v err=%v", ts, err)
	}
	domains, _ = runInfo(t, task.ID)
	if !scopeHas(domains, injectedDom) {
		t.Fatalf("re-approval did not refresh the egress snapshot: domains=%v", domains)
	}

	// AddOperatorScope on a task that did not select the company also snapshots.
	task2, err := pg.CreateTaskWithOptions("frozen-late-"+suffix, "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions late: %v", err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task2.ID) })
	if _, err := as.AddOperatorScope(task2.ID, "company", strconv.FormatInt(compID, 10), "operator approval"); err != nil {
		t.Fatalf("AddOperatorScope on existing task: %v", err)
	}
	domains, cidrs = runInfo(t, task2.ID)
	if !scopeHas(domains, approvedDom) || !scopeHas(domains, injectedDom) || !scopeHas(cidrs, approvedCIDR) {
		t.Fatalf("approval snapshot incomplete: domains=%v cidrs=%v", domains, cidrs)
	}

	// Removing the company grant revokes the materialized egress, so the proxy
	// does not stay open after the operator deletes the scope row.
	rows, err := as.ListTaskScope(task2.ID)
	if err != nil {
		t.Fatalf("ListTaskScope: %v", err)
	}
	companyScopeID := int64(0)
	for _, r := range rows {
		if r.Kind == "company" && r.CompanyID != nil && *r.CompanyID == compID {
			companyScopeID = r.ID
		}
	}
	if companyScopeID == 0 {
		t.Fatal("company scope row not found")
	}
	if ok, err := as.DeleteTaskScope(task2.ID, companyScopeID); err != nil || !ok {
		t.Fatalf("DeleteTaskScope: ok=%v err=%v", ok, err)
	}
	domains, cidrs = runInfo(t, task2.ID)
	if len(domains) != 0 || len(cidrs) != 0 {
		t.Fatalf("revoked company grant still grants egress: domains=%v cidrs=%v", domains, cidrs)
	}
}

// TestSandboxCompanyDeclarationGrantsEgress is the contract that the company
// declaration is the egress approval: a task scoped to a company gets that
// company's declared company_scope rules at task start, even when no task_scope
// row for it is operator-approved. It also pins the frozen-by-design property:
// a later company scope write does not widen a task whose snapshot exists.
func TestSandboxCompanyDeclarationGrantsEgress(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("ARTEX_PG_DSN"))
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN not set")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = pg.Close() })

	suffix := strconv.FormatInt(time.Now().UnixNano(), 36)
	declaredDom := "declared-" + suffix + ".test"
	declaredCIDR := "203.0.113.0/24"
	compID, _, _, _, _, err := pg.Companies().CreateCompanyWithScope(
		"DeclaredCo-"+suffix, "",
		[]db.ScopeInput{
			{Kind: "domain", Value: declaredDom},
			{Kind: "cidr", Value: declaredCIDR},
		},
		"test fixture",
	)
	if err != nil {
		t.Fatalf("CreateCompanyWithScope: %v", err)
	}

	// CompanyScopeByAgent records the company on the task without an operator
	// approval click, which is the live state this fix has to honour.
	task, err := pg.CreateTaskWithOptions("declared-"+suffix, "goal", db.TaskCreateOptions{
		CompanyIDs:          []int64{compID},
		CompanyScopeByAgent: true,
	})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions: %v", err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
	taskID := strconv.FormatInt(task.ID, 10)

	rows, err := pg.Assets().ListTaskScope(task.ID)
	if err != nil {
		t.Fatalf("ListTaskScope: %v", err)
	}
	if len(rows) == 0 {
		t.Fatal("task has no scope rows")
	}
	for _, r := range rows {
		if r.ApprovedByOperator {
			t.Fatalf("fixture is wrong: row %d is operator-approved: %+v", r.ID, r)
		}
	}
	var frozenBefore int
	if err := pg.QueryRow(`SELECT count(*) FROM task_scope_egress WHERE task_id=$1`, task.ID).Scan(&frozenBefore); err != nil {
		t.Fatalf("count frozen: %v", err)
	}
	if frozenBefore != 0 {
		t.Fatalf("fixture is wrong: %d egress rows already frozen", frozenBefore)
	}

	info := taskSandboxRunInfo(pg, t.TempDir(), taskID)
	if !scopeHas(info.ScopeDomains, declaredDom) || !scopeHas(info.ScopeCIDRs, declaredCIDR) {
		t.Fatalf("company declaration did not reach egress scope: domains=%v cidrs=%v", info.ScopeDomains, info.ScopeCIDRs)
	}

	var frozenAfter int
	if err := pg.QueryRow(`SELECT count(*) FROM task_scope_egress WHERE task_id=$1`, task.ID).Scan(&frozenAfter); err != nil {
		t.Fatalf("count frozen: %v", err)
	}
	if frozenAfter == 0 {
		t.Fatalf("task start wrote no frozen egress rows")
	}

	// The snapshot is written once: a later write to the company scope must not
	// silently widen a task whose grant was already frozen.
	injectedDom := "widened-" + suffix + ".test"
	if added, _, _, errs := pg.Companies().AddScope(compID, []string{injectedDom}, "agent widen after start"); added != 1 {
		t.Fatalf("company scope write: added=%d errs=%v", added, errs)
	}
	info = taskSandboxRunInfo(pg, t.TempDir(), taskID)
	if scopeHas(info.ScopeDomains, injectedDom) {
		t.Fatalf("post-start company write widened the task egress: domains=%v", info.ScopeDomains)
	}
	if !scopeHas(info.ScopeDomains, declaredDom) {
		t.Fatalf("declared domain disappeared from scope: domains=%v", info.ScopeDomains)
	}
}
