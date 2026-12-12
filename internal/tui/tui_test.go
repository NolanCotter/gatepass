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
}
