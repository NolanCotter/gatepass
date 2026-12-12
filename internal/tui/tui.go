// Package tui provides the interactive command surface while delegating all mutations to app services.
package tui

import (
	"fmt"
	"github.com/NolanCotter/gatepass/internal/state"
	"github.com/charmbracelet/bubbles/table"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"io"
)

type model struct{ table table.Model }

func Dashboard(shares []state.Share) (tea.Model, error) {
	rows := make([]table.Row, 0, len(shares))
	for _, s := range shares {
		rows = append(rows, table.Row{s.Hostname, s.Status, s.ExpiresAt.Local().Format("Jan 02 15:04"), fmt.Sprint(s.MaximumDevices)})
	}
	t := table.New(table.WithColumns([]table.Column{{Title: "Share", Width: 30}, {Title: "Status", Width: 12}, {Title: "Expires", Width: 18}, {Title: "Devices", Width: 10}}), table.WithRows(rows), table.WithFocused(true), table.WithHeight(12))
	t.SetStyles(table.DefaultStyles())
	return model{t}, nil
}
func (m model) Init() tea.Cmd { return nil }
func (m model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	if k, ok := msg.(tea.KeyMsg); ok && (k.String() == "q" || k.String() == "ctrl+c") {
		return m, tea.Quit
	}
	var c tea.Cmd
	m.table, c = m.table.Update(msg)
	return m, c
}
func (m model) View() string {
	return lipgloss.NewStyle().Bold(true).Render("GatePass — Temporary Access") + "\n\n" + m.table.View() + "\n\nq quit • use the CLI to create, revoke, or extend shares\n"
}
func Run(w io.Writer, shares []state.Share) error {
	m, e := Dashboard(shares)
	if e != nil {
		return e
	}
	_, e = tea.NewProgram(m, tea.WithOutput(w)).Run()
	return e
}
