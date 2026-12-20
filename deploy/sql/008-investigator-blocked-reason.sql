-- Older traces and decisions outside the final lowering check have no blocker.
ALTER TABLE dokimasia.investigator_trace ADD COLUMN IF NOT EXISTS blocked_reason text;

-- Append the column in place to retain existing view consumers and grants.
CREATE OR REPLACE VIEW dokimasia.portal_investigator_runs WITH (security_barrier = true) AS
SELECT j.job_id, j.mailbox, j.uidvalidity, j.uid, j.message_id, j.gate_reasons,
       j.phase1_level, j.phase1_verdict, j.phase1_confidence, j.hold_alert,
       j.status AS job_status, j.created_at AS job_created_at, j.finished_at AS job_finished_at,
       t.trace_id, t.verdict, t.confidence, t.pivot_detected, t.solicitation_verified,
       t.contract_outcome, t.contract_reason, t.summary, t.reasoning, t.evidence_refs,
       CASE WHEN jsonb_typeof(t.tool_calls) = 'array' THEN jsonb_array_length(t.tool_calls)
            ELSE 0 END AS tool_call_count,
       t.model, t.latency_ms, m.from_addr, m.from_domain, m.subject, t.blocked_reason
FROM dokimasia.investigator_job j
LEFT JOIN LATERAL (
    SELECT tr.* FROM dokimasia.investigator_trace tr
    WHERE tr.job_id = j.job_id
    ORDER BY tr.trace_id DESC LIMIT 1
) t ON true
LEFT JOIN dokimasia.mail m
    ON m.mailbox = j.mailbox AND m.uidvalidity = j.uidvalidity AND m.uid = j.uid;
