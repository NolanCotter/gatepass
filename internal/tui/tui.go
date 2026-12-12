// Package tui provides the interactive command surface while delegating all mutations to app services.
package tui

import (
	"fmt"
	"io"

	"github.com/NolanCotter/gatepass/internal/state"
	"github.com/charmbracelet/bubbles/table"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// Actions are the mutations the dashboard may trigger. Nil actions
// disable the corresponding keys. The app layer owns all side effects
// (store writes, Caddy apply/remove, audit).
type Actions struct {
	Revoke func(id string) (string, error)
	Extend func(id string) (state.Share, error)
}

type model struct {
	table         table.Model
	shares        []state.Share
	actions       Actions
	detail        bool
	confirmRevoke bool
	status        string
}

func rowsFrom(shares []state.Share) []table.Row {
	rows := make([]table.Row, 0, len(shares))
	for _, s := range shares {
		rows = append(rows, table.Row{s.Hostname, s.Status, s.ExpiresAt.Local().Format("Jan 02 15:04"), fmt.Sprint(s.MaximumDevices)})
	}
	return rows
}

func newTable(shares []state.Share) table.Model {
	t := table.New(table.WithColumns([]table.Column{{Title: "Share", Width: 30}, {Title: "Status", Width: 12}, {Title: "Expires", Width: 18}, {Title: "Devices", Width: 10}}), table.WithRows(rowsFrom(shares)), table.WithFocused(true), table.WithHeight(12))
	t.SetStyles(table.DefaultStyles())
	return t
}

func Dashboard(shares []state.Share) (tea.Model, error) {
	return DashboardWithActions(shares, Actions{})
}

func DashboardWithActions(shares []state.Share, actions Actions) (tea.Model, error) {
	return model{table: newTable(shares), shares: shares, actions: actions}, nil
}

func (m model) Init() tea.Cmd { return nil }

func (m model) selected() (state.Share, bool) {
	if len(m.shares) == 0 {
		return state.Share{}, false
	}
	i := m.table.Cursor()
	if i < 0 || i >= len(m.shares) {
		return state.Share{}, false
	}
	return m.shares[i], true
}

func (m model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	if k, ok := msg.(tea.KeyMsg); ok {
		switch k.String() {
		case "q", "ctrl+c":
			if m.confirmRevoke {
				m.confirmRevoke = false
				return m, nil
			}
			return m, tea.Quit
		case "enter":
			if _, ok := m.selected(); ok {
				m.detail = !m.detail
			}
			return m, nil
		case "x":
			if m.actions.Revoke != nil {
				if _, ok := m.selected(); ok {
					m.confirmRevoke = true
				}
			}
			return m, nil
		case "y":
			if m.confirmRevoke && m.actions.Revoke != nil {
				m.confirmRevoke = false
				if sh, ok := m.selected(); ok {
					message, err := m.actions.Revoke(sh.ID)
					if err != nil {
						m.status = "revoke failed: " + err.Error()
					} else {
						m.status = message
						for i := range m.shares {
							if m.shares[i].ID == sh.ID {
								m.shares[i].Status = "revoked"
							}
						}
						m.table.SetRows(rowsFrom(m.shares))
					}
				}
			}
			return m, nil
		case "n", "esc":
			m.confirmRevoke = false
			return m, nil
		case "e":
			if m.actions.Extend != nil {
				if sh, ok := m.selected(); ok {
					updated, err := m.actions.Extend(sh.ID)
					if err != nil {
						m.status = "extend failed: " + err.Error()
					} else {
						for i := range m.shares {
							if m.shares[i].ID == sh.ID {
								m.shares[i] = updated
							}
						}
						m.table.SetRows(rowsFrom(m.shares))
						m.status = "extended " + updated.Hostname + " to " + updated.ExpiresAt.Local().Format("Jan 02 15:04")
					}
				}
			}
			return m, nil
		}
	}
	var c tea.Cmd
	m.table, c = m.table.Update(msg)
	return m, c
}

func (m model) View() string {
	out := lipgloss.NewStyle().Bold(true).Render("GatePass — Temporary Access") + "\n\n" + m.table.View() + "\n"
	if m.confirmRevoke {
		if sh, ok := m.selected(); ok {
			out += fmt.Sprintf("\nRevoke %s? Press y to confirm, n to cancel.\n", sh.Hostname)
		}
	} else if m.detail {
		if sh, ok := m.selected(); ok {
			out += fmt.Sprintf("\n%s  status=%s  expires=%s  max_devices=%d  require_https=%v\n", sh.Hostname, sh.Status, sh.ExpiresAt.Local().Format("2006-01-02 15:04"), sh.MaximumDevices, sh.RequireHTTPS)
		}
	}
	if m.status != "" {
		out += "\n" + m.status + "\n"
	}
	out += "\nenter details • x revoke • e extend • q quit • use the CLI for all other operations\n"
	return out
}

func Run(w io.Writer, shares []state.Share) error {
	return RunWithActions(w, shares, Actions{})
}

func RunWithActions(w io.Writer, shares []state.Share, actions Actions) error {
	m, e := DashboardWithActions(shares, actions)
	if e != nil {
		return e
	}
	_, e = tea.NewProgram(m, tea.WithOutput(w)).Run()
	return e
}
