package tui

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/NolanCotter/gatepass/internal/state"
	tea "github.com/charmbracelet/bubbletea"
)

func testShares() []state.Share {
	now := time.Now()
	return []state.Share{
		{ID: "s1", Hostname: "one.example.test", Status: "active", ExpiresAt: now.Add(time.Hour), MaximumDevices: 2, RequireHTTPS: true},
		{ID: "s2", Hostname: "two.example.test", Status: "active", ExpiresAt: now.Add(2 * time.Hour), MaximumDevices: 1},
	}
}

func keyRunes(s string) tea.KeyMsg {
	return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s)}
}

func TestDetailViewAndRevokeConfirmFlow(t *testing.T) {
	var revoked []string
	actions := Actions{
		Revoke: func(id string) (string, error) {
			revoked = append(revoked, id)
			return "revoked " + id, nil
		},
	}
	m, err := DashboardWithActions(testShares(), actions)
	if err != nil {
		t.Fatal(err)
	}
	// Enter toggles detail for the selected (first) share.
	next, _ := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	view := next.View()
	if !strings.Contains(view, "one.example.test") || !strings.Contains(view, "require_https=true") {
		t.Fatalf("detail view missing fields:\n%s", view)
	}
	// x asks for confirmation; nothing revoked yet.
	next, _ = next.Update(keyRunes("x"))
	if !strings.Contains(next.View(), "Press y to confirm") {
		t.Fatalf("confirm prompt missing:\n%s", next.View())
	}
	if len(revoked) != 0 {
		t.Fatalf("revoked before confirmation: %#v", revoked)
	}
	// n cancels.
	next, _ = next.Update(keyRunes("n"))
	if len(revoked) != 0 || strings.Contains(next.View(), "Press y to confirm") {
		t.Fatalf("cancel failed: revoked=%#v view=%s", revoked, next.View())
	}
	// x then y revokes the selected share and updates the table.
	next, _ = next.Update(keyRunes("x"))
	next, _ = next.Update(keyRunes("y"))
	if len(revoked) != 1 || revoked[0] != "s1" {
		t.Fatalf("revoked=%#v", revoked)
	}
	if !strings.Contains(next.View(), "revoked one.example.test") && !strings.Contains(next.View(), "revoked s1") {
		t.Fatalf("status line missing:\n%s", next.View())
	}
}

func TestExtendActionUpdatesRow(t *testing.T) {
	actions := Actions{
		Extend: func(id string) (state.Share, error) {
			if id != "s1" {
				return state.Share{}, errors.New("wrong id")
			}
			shares := testShares()
			shares[0].ExpiresAt = shares[0].ExpiresAt.Add(24 * time.Hour)
			return shares[0], nil
		},
	}
	m, err := DashboardWithActions(testShares(), actions)
	if err != nil {
		t.Fatal(err)
	}
	next, _ := m.Update(keyRunes("e"))
	if !strings.Contains(next.View(), "extended one.example.test") {
		t.Fatalf("extend status missing:\n%s", next.View())
	}
}

func TestCreateWizardFlow(t *testing.T) {
	var got CreateRequest
	actions := Actions{
		Create: func(req CreateRequest) (CreateResult, error) {
			got = req
			created := state.Share{ID: "s3", Hostname: req.Hostname, Status: "active", ExpiresAt: time.Now().Add(4 * time.Hour), MaximumDevices: 2, RequireHTTPS: true}
			return CreateResult{Share: created, URL: "https://" + req.Hostname, AccessCode: "TEST-CODE"}, nil
		},
	}
	m, err := DashboardWithActions(testShares(), actions)
	if err != nil {
		t.Fatal(err)
	}
	next, _ := m.Update(keyRunes("c"))
	if !strings.Contains(next.View(), "New share") {
		t.Fatalf("wizard did not open:\n%s", next.View())
	}
	// Service, hostname, then accept the default expiry and devices.
	next, _ = next.Update(keyRunes("svc-1"))
	if !strings.Contains(next.View(), "svc-1") {
		t.Fatalf("typed service missing from wizard:\n%s", next.View())
	}
	next, _ = next.Update(tea.KeyMsg{Type: tea.KeyEnter})
	next, _ = next.Update(keyRunes("new.example.test"))
	next, _ = next.Update(tea.KeyMsg{Type: tea.KeyEnter})
	next, _ = next.Update(tea.KeyMsg{Type: tea.KeyEnter})
	next, _ = next.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if !strings.Contains(next.View(), "Press y to create") {
		t.Fatalf("review step missing:\n%s", next.View())
	}
	if !strings.Contains(next.View(), "https://new.example.test") {
		t.Fatalf("review lacks hostname:\n%s", next.View())
	}
	next, _ = next.Update(keyRunes("y"))
	if got.Service != "svc-1" || got.Hostname != "new.example.test" || got.Expiry != "" || got.MaximumDevices != 0 {
		t.Fatalf("callback request = %#v", got)
	}
	view := next.View()
	for _, want := range []string{"created new.example.test", "TEST-CODE", "new.example.test"} {
		if !strings.Contains(view, want) {
			t.Fatalf("missing %q after create:\n%s", want, view)
		}
	}
	if strings.Contains(view, "Press y to create") || strings.Contains(view, "New share") {
		t.Fatalf("wizard still open after create:\n%s", view)
	}
}

func TestCreateWizardPassesExplicitFields(t *testing.T) {
	var got CreateRequest
	actions := Actions{
		Create: func(req CreateRequest) (CreateResult, error) {
			got = req
			return CreateResult{Share: state.Share{ID: "s9", Hostname: req.Hostname, Status: "active", ExpiresAt: time.Now().Add(time.Hour), MaximumDevices: req.MaximumDevices}, AccessCode: "CODE"}, nil
		},
	}
	m, err := DashboardWithActions(testShares(), actions)
	if err != nil {
		t.Fatal(err)
	}
	next, _ := m.Update(keyRunes("c"))
	for _, step := range []struct {
		value string
		enter bool
	}{
		{"svc-2", true},
		{"edge.example.test", true},
		{"90m", true},
		{"3", true},
	} {
		if step.value != "" {
			next, _ = next.Update(keyRunes(step.value))
		}
		next, _ = next.Update(tea.KeyMsg{Type: tea.KeyEnter})
	}
	next, _ = next.Update(keyRunes("y"))
	if got.Service != "svc-2" || got.Hostname != "edge.example.test" || got.Expiry != "90m" || got.MaximumDevices != 3 {
		t.Fatalf("callback request = %#v", got)
	}
	if !strings.Contains(next.View(), "created edge.example.test") {
		t.Fatalf("create status missing:\n%s", next.View())
	}
}

func TestCreateWizardValidation(t *testing.T) {
	actions := Actions{Create: func(req CreateRequest) (CreateResult, error) {
		t.Fatal("create callback called for invalid input")
		return CreateResult{}, nil
	}}
	m, err := DashboardWithActions(testShares(), actions)
	if err != nil {
		t.Fatal(err)
	}
	// Empty service is rejected in place.
	next, _ := m.Update(keyRunes("c"))
	next, _ = next.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if !strings.Contains(next.View(), "service is required") || !strings.Contains(next.View(), "New share") {
		t.Fatalf("missing service validation:\n%s", next.View())
	}
	next, _ = next.Update(keyRunes("svc-1"))
	next, _ = next.Update(tea.KeyMsg{Type: tea.KeyEnter})
	next, _ = next.Update(keyRunes("host.example.test"))
	next, _ = next.Update(tea.KeyMsg{Type: tea.KeyEnter})
	// Invalid expiry is rejected before the review step.
	next, _ = next.Update(keyRunes("soon"))
	next, _ = next.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if !strings.Contains(next.View(), "positive duration") {
		t.Fatalf("missing expiry validation:\n%s", next.View())
	}
	next, _ = next.Update(tea.KeyMsg{Type: tea.KeyBackspace})
	next, _ = next.Update(tea.KeyMsg{Type: tea.KeyBackspace})
	next, _ = next.Update(tea.KeyMsg{Type: tea.KeyBackspace})
	next, _ = next.Update(tea.KeyMsg{Type: tea.KeyBackspace})
	next, _ = next.Update(keyRunes("1h"))
	next, _ = next.Update(tea.KeyMsg{Type: tea.KeyEnter})
	// Invalid device count is rejected in place.
	next, _ = next.Update(keyRunes("many"))
	next, _ = next.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if !strings.Contains(next.View(), "non-negative number") {
		t.Fatalf("missing devices validation:\n%s", next.View())
	}
}

func TestCreateWizardCancel(t *testing.T) {
	called := false
	actions := Actions{Create: func(req CreateRequest) (CreateResult, error) {
		called = true
		return CreateResult{}, nil
	}}
	m, err := DashboardWithActions(testShares(), actions)
	if err != nil {
		t.Fatal(err)
	}
	next, _ := m.Update(keyRunes("c"))
	next, _ = next.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if strings.Contains(next.View(), "New share") {
		t.Fatalf("esc did not close wizard:\n%s", next.View())
	}
	next, _ = next.Update(keyRunes("y"))
	if called {
		t.Fatal("create ran after cancel")
	}
}

func TestNoActionsDisablesMutations(t *testing.T) {
	m, err := Dashboard(testShares())
	if err != nil {
		t.Fatal(err)
	}
	next, _ := m.Update(keyRunes("x"))
	if strings.Contains(next.View(), "Press y") {
		t.Fatal("revoke prompt shown without actions")
	}
	next, _ = next.Update(keyRunes("y"))
	if strings.Contains(next.View(), "revoked") {
		t.Fatal("mutation happened without actions")
	}
	next, _ = next.Update(keyRunes("c"))
	if strings.Contains(next.View(), "New share") {
		t.Fatal("wizard opened without a Create action")
	}
}
