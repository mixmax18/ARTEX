package intercept

import (
	"context"
	"strings"
	"testing"
)

// A low-risk ask is settled by the system when the global policy is on: no
// pending row is created, the decision is attributed to system, and the rule or
// model source is preserved in the reason.
func TestHandleAskAutoApprovesLowRisk(t *testing.T) {
	d := targetTestDB(t)
	ic := New(d)
	if err := d.SetBool(SettingAutoApproveLowRisk, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = d.SetBool(SettingAutoApproveLowRisk, false)
		_, _ = d.Exec(`DELETE FROM intercept_pending WHERE reason LIKE '%[auto-approved: risk low%'`)
	})

	dec := Decision{Action: "ask", Message: "[model] ask a read-only command", TimeoutEnabled: true, TimeoutSeconds: 1, TimeoutAction: "deny"}
	if !ic.HandleAsk(context.Background(), 0, dec, "Bash", []byte(`{"command":"id"}`)) {
		t.Fatal("low-risk ask was not auto-approved")
	}

	var status, decidedBy, reason, source string
	if err := d.QueryRow(`SELECT status, decided_by, reason, decision_source FROM intercept_pending ORDER BY id DESC LIMIT 1`).
		Scan(&status, &decidedBy, &reason, &source); err != nil {
		t.Fatal(err)
	}
	if status != "allowed" || decidedBy != "system" || source != "model" {
		t.Fatalf("status=%q decided_by=%q source=%q", status, decidedBy, source)
	}
	if !strings.Contains(reason, "[auto-approved: risk low, score 10]") {
		t.Fatalf("reason = %q", reason)
	}
}
