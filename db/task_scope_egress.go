package db

import "database/sql"

// egressExecer is satisfied by *DB, *sql.DB and *sql.Tx.
type egressExecer interface {
	Exec(query string, args ...any) (sql.Result, error)
}

// ScopeEgress is one materialized egress entry an operator approval granted.
type ScopeEgress struct {
	Kind  string // domain|cidr
	Value string
}

// snapshotCompanyEgressSQL freezes the domains and CIDRs a company grant covers
// right now: its company_scope rows plus the domains/IPs attributed to it. The
// sandbox proxy reads task_scope_egress, so inventory written after this point
// (add_company_scope, new attributed assets) cannot widen an approved task.
const snapshotCompanyEgressSQL = `
INSERT INTO task_scope_egress(task_id, kind, value, company_id)
SELECT $1, e.kind, e.value, e.company_id
FROM (
    SELECT 'domain' AS kind, lower(trim(cs.domain)) AS value, cs.company_id
    FROM company_scope cs
    JOIN unnest($2::bigint[]) AS ids(id) ON ids.id = cs.company_id
    WHERE cs.kind = 'domain' AND COALESCE(cs.domain, '') <> ''
    UNION ALL
    SELECT 'cidr', cs.net::text, cs.company_id
    FROM company_scope cs
    JOIN unnest($2::bigint[]) AS ids(id) ON ids.id = cs.company_id
    WHERE cs.kind IN ('ip', 'cidr') AND cs.net IS NOT NULL
    UNION ALL
    SELECT 'domain', lower(trim(a.root_domain)), a.company_id
    FROM assets a
    JOIN unnest($2::bigint[]) AS ids(id) ON ids.id = a.company_id
    WHERE COALESCE(a.root_domain, '') <> ''
    UNION ALL
    SELECT 'domain', lower(trim(a.domain)), a.company_id
    FROM assets a
    JOIN unnest($2::bigint[]) AS ids(id) ON ids.id = a.company_id
    WHERE COALESCE(a.domain, '') <> ''
    UNION ALL
    SELECT 'cidr', trim(a.ip), a.company_id
    FROM assets a
    JOIN unnest($2::bigint[]) AS ids(id) ON ids.id = a.company_id
    WHERE COALESCE(a.ip, '') <> ''
) e
WHERE e.value <> ''
ON CONFLICT DO NOTHING`

// snapshotCompanyEgress records the current inventory of every given company as
// task egress. Call it only from an operator-approval path.
func snapshotCompanyEgress(ex egressExecer, taskID int64, companyIDs []int64) error {
	if taskID <= 0 || len(companyIDs) == 0 {
		return nil
	}
	_, err := ex.Exec(snapshotCompanyEgressSQL, taskID, companyIDs)
	return err
}

// freezeTaskCompanyEgressSQL materializes the domains and CIDRs every company
// declaration of one task covers right now. Unlike snapshotCompanyEgressSQL it
// deliberately reads company_scope only: the operator's declared company scope
// is the grant, while attributed assets are inventory the planner can grow.
const freezeTaskCompanyEgressSQL = `
INSERT INTO task_scope_egress(task_id, kind, value, company_id)
SELECT ts.task_id,
       CASE WHEN cs.kind = 'domain' THEN 'domain' ELSE 'cidr' END,
       CASE WHEN cs.kind = 'domain' THEN lower(trim(cs.domain)) ELSE cs.net::text END,
       cs.company_id
FROM task_scope ts
JOIN company_scope cs ON cs.company_id = ts.company_id
WHERE ts.task_id = $1
  AND ts.kind = 'company'
  AND ts.company_id IS NOT NULL
  AND (
        (cs.kind = 'domain' AND COALESCE(cs.domain, '') <> '')
     OR (cs.kind IN ('ip', 'cidr') AND cs.net IS NOT NULL)
  )
ON CONFLICT DO NOTHING`

// FreezeTaskEgress materializes the company_scope rules the task's company
// declarations cover, so the per-task egress proxy grants them without a
// separate task_scope approval row. A company declaration is the approval.
//
// It writes at most one snapshot per task: when the task already holds frozen
// rows, nothing changes. That is what makes it idempotent across restarts and
// keeps a later company edit, or a company attached to the task after it
// started, from silently widening egress the task already had (GHSA-4m9x-c3fg-cwjr).
// An explicit operator decision is what refreshes a snapshot: AddOperatorScope
// re-snapshots the approved company.
func (d *DB) FreezeTaskEgress(taskID int64) error {
	if taskID <= 0 {
		return nil
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var existing int
	if err := tx.QueryRow(`SELECT count(*) FROM task_scope_egress WHERE task_id=$1`, taskID).Scan(&existing); err != nil {
		return err
	}
	if existing > 0 {
		return nil
	}
	if _, err := tx.Exec(`DELETE FROM task_scope_egress WHERE task_id=$1`, taskID); err != nil {
		return err
	}
	if _, err := tx.Exec(freezeTaskCompanyEgressSQL, taskID); err != nil {
		return err
	}
	return tx.Commit()
}

// CompanyEgressForTask returns the frozen entries one operator-approved company
// grant gave this task. A company without entries grants no egress.
func (d *DB) CompanyEgressForTask(taskID, companyID int64) ([]ScopeEgress, error) {
	rows, err := d.Query(`
SELECT kind, value FROM task_scope_egress
WHERE task_id=$1 AND company_id=$2
ORDER BY kind, value`, taskID, companyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ScopeEgress
	for rows.Next() {
		var e ScopeEgress
		if err := rows.Scan(&e.Kind, &e.Value); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
