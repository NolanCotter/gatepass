// Package tui provides the interactive command surface while delegating all mutations to app services.
package tui

import (
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/NolanCotter/gatepass/internal/state"
	"github.com/charmbracelet/bubbles/table"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// CreateRequest is the operator input from the interactive creation
// wizard. Empty expiry and zero devices mean "use the configured
// default", matching the CLI.
type CreateRequest struct {
	Service        string
	Hostname       string
	Expiry         string
	MaximumDevices int
}

// CreateResult is the created share plus the one-time access code the
// operator must hand out.
type CreateResult struct {
	Share      state.Share
	URL        string
	AccessCode string
}

// Actions are the mutations the dashboard may trigger. Nil actions
// disable the corresponding keys. The app layer owns all side effects
// (store writes, Caddy apply/remove, audit).
type Actions struct {
	Revoke func(id string) (string, error)
	Extend func(id string) (state.Share, error)
	Create func(CreateRequest) (CreateResult, error)
}

// Wizard steps, in order. The final step reviews the request.
const (
	wizardService = iota
	wizardHostname
	wizardExpiry
	wizardDevices
	wizardConfirm
)

type model struct {
	table         table.Model
	shares        []state.Share
	actions       Actions
	detail        bool
	confirmRevoke bool
	wizard        bool
	step          int
	inputs        []textinput.Model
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

// newWizardInputs builds the four text fields of the creation wizard.
func newWizardInputs() []textinput.Model {
	service := textinput.New()
	service.Prompt = ""
	service.Placeholder = "service ID (gatepass services list)"
	service.CharLimit = 128
	hostname := textinput.New()
	hostname.Prompt = ""
	hostname.Placeholder = "public hostname, e.g. files.example.com"
	hostname.CharLimit = 253
	expiry := textinput.New()
	expiry.Prompt = ""
	expiry.Placeholder = "duration, e.g. 4h (empty uses the default)"
	expiry.CharLimit = 32
	devices := textinput.New()
	devices.Prompt = ""
	devices.Placeholder = "max devices (empty uses the default)"
	devices.CharLimit = 6
	service.Focus()
	return []textinput.Model{service, hostname, expiry, devices}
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

func (m model) openWizard() model {
	m.wizard = true
	m.step = wizardService
	m.inputs = newWizardInputs()
	m.detail = false
	m.confirmRevoke = false
	m.status = ""
	return m
}

func (m model) closeWizard() model {
	m.wizard = false
	m.step = wizardService
	m.inputs = nil
	return m
}

// wizardRequest builds the request from the current field values.
func (m model) wizardRequest() (CreateRequest, error) {
	req := CreateRequest{Service: strings.TrimSpace(m.inputs[wizardService].Value()), Hostname: strings.TrimSpace(m.inputs[wizardHostname].Value()), Expiry: strings.TrimSpace(m.inputs[wizardExpiry].Value())}
	if req.Service == "" {
		return req, fmt.Errorf("service is required")
	}
	if req.Hostname == "" {
		return req, fmt.Errorf("hostname is required")
	}
	if req.Expiry != "" {
		d, err := time.ParseDuration(req.Expiry)
		if err != nil || d <= 0 {
			return req, fmt.Errorf("expiry must be a positive duration like 4h")
		}
	}
	if raw := strings.TrimSpace(m.inputs[wizardDevices].Value()); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			return req, fmt.Errorf("max devices must be a non-negative number")
		}
		req.MaximumDevices = n
	}
	return req, nil
}

func (m model) submitWizard() (tea.Model, tea.Cmd) {
	req, err := m.wizardRequest()
	if err != nil {
		m.status = "create failed: " + err.Error()
		return m, nil
	}
	res, err := m.actions.Create(req)
	if err != nil {
		m.status = "create failed: " + err.Error()
		return m, nil
	}
	m = m.closeWizard()
	replaced := false
	for i := range m.shares {
		if m.shares[i].ID == res.Share.ID {
			m.shares[i] = res.Share
			replaced = true
			break
		}
	}
	if !replaced {
		m.shares = append(m.shares, res.Share)
	}
	m.table.SetRows(rowsFrom(m.shares))
	m.status = "created " + res.Share.Hostname + " — access code " + res.AccessCode
	return m, nil
}

func (m model) updateWizard(k tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch k.String() {
	case "ctrl+c":
		return m, tea.Quit
	case "esc":
		m = m.closeWizard()
		m.status = "share creation cancelled"
		return m, nil
	}
	if m.step == wizardConfirm {
		switch k.String() {
		case "y", "enter":
			return m.submitWizard()
		case "n":
			m = m.closeWizard()
			m.status = "share creation cancelled"
		}
		return m, nil
	}
	if k.String() == "enter" {
		switch m.step {
		case wizardService:
			if strings.TrimSpace(m.inputs[wizardService].Value()) == "" {
				m.status = "create failed: service is required"
				return m, nil
			}
		case wizardHostname:
			if strings.TrimSpace(m.inputs[wizardHostname].Value()) == "" {
				m.status = "create failed: hostname is required"
				return m, nil
			}
		case wizardExpiry:
			if raw := strings.TrimSpace(m.inputs[wizardExpiry].Value()); raw != "" {
				if d, err := time.ParseDuration(raw); err != nil || d <= 0 {
					m.status = "create failed: expiry must be a positive duration like 4h"
					return m, nil
				}
			}
		case wizardDevices:
			if raw := strings.TrimSpace(m.inputs[wizardDevices].Value()); raw != "" {
				if n, err := strconv.Atoi(raw); err != nil || n < 0 {
					m.status = "create failed: max devices must be a non-negative number"
					return m, nil
				}
			}
		}
		m.inputs[m.step].Blur()
		m.step++
		if m.step < len(m.inputs) {
			m.inputs[m.step].Focus()
		}
		m.status = ""
		return m, nil
	}
	var cmd tea.Cmd
	m.inputs[m.step], cmd = m.inputs[m.step].Update(k)
	return m, cmd
}

func (m model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	if k, ok := msg.(tea.KeyMsg); ok {
		if m.wizard {
			return m.updateWizard(k)
		}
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
		case "c":
			if m.actions.Create != nil {
				m = m.openWizard()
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

// wizardView renders the active step (or the review) plus the status.
func (m model) wizardView() string {
	labels := []string{"service", "hostname", "expiry", "devices"}
	if m.step == wizardConfirm {
		req, err := m.wizardRequest()
		out := "Create share?\n"
		out += fmt.Sprintf("  service:   %s\n", req.Service)
		out += fmt.Sprintf("  hostname:  https://%s\n", req.Hostname)
		expiry := req.Expiry
		if expiry == "" {
			expiry = "(configured default)"
		}
		out += fmt.Sprintf("  expires:   %s\n", expiry)
		devices := "configured default"
		if req.MaximumDevices > 0 {
			devices = fmt.Sprint(req.MaximumDevices)
		}
		out += fmt.Sprintf("  devices:   %s\n", devices)
		if err != nil {
			out += "\n" + err.Error() + "\n"
		}
		return out + "\nPress y to create, n to cancel.\n"
	}
	out := "New share\n"
	for i, in := range m.inputs {
		cursor := "  "
		if i == m.step {
			cursor = "> "
		}
		out += fmt.Sprintf("%s%-10s %s\n", cursor, labels[i]+":", in.View())
	}
	out += "\nenter next • esc cancel\n"
	return out
}

func (m model) View() string {
	if m.wizard {
		out := lipgloss.NewStyle().Bold(true).Render("GatePass — Temporary Access") + "\n\n" + m.wizardView()
		if m.status != "" {
			out += "\n" + m.status + "\n"
		}
		return out
	}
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
	keys := "enter details • x revoke • e extend • q quit"
	if m.actions.Create != nil {
		keys = "enter details • c new share • x revoke • e extend • q quit"
	}
	out += "\n" + keys + " • use the CLI for all other operations\n"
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
