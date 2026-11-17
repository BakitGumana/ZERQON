// Package tui is the terminal console: run scans, watch module progress
// live, and see findings. Same engine and store as the web console.
package tui

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/google/uuid"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
	"github.com/IloveSinigang666/roastmywebsite/internal/detection"
	"github.com/IloveSinigang666/roastmywebsite/internal/engine"
	"github.com/IloveSinigang666/roastmywebsite/internal/httpclient"
	"github.com/IloveSinigang666/roastmywebsite/internal/storage"
	"github.com/IloveSinigang666/roastmywebsite/internal/templates"
)

var (
	titleStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("114"))
	mutedStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("244"))
	goodStyle  = lipgloss.NewStyle().Foreground(lipgloss.Color("114"))
	errStyle   = lipgloss.NewStyle().Foreground(lipgloss.Color("203"))
)

var modes = []string{"safe", "passive", "active", "aggressive"}

type eventMsg struct{ line string }
type findingMsg struct{ line string }
type doneMsg struct{ err string }

type model struct {
	store     *storage.Store
	input     textinput.Model
	mode      int
	events    []string
	findings  []string
	running   bool
	err       string
	confirmed bool // permission gate for active/aggressive modes
	msgs      chan tea.Msg
	bus       *core.EventBus
}

func initialModel(st *storage.Store) model {
	in := textinput.New()
	in.Placeholder = "https://target.example"
	in.Focus()
	in.Width = 50
	return model{store: st, input: in, msgs: make(chan tea.Msg, 128)}
}

// listenFor returns a Cmd that waits for the next background message.
func listenFor(ch chan tea.Msg) tea.Cmd {
	return func() tea.Msg { return <-ch }
}

func (m model) Init() tea.Cmd { return textinput.Blink }

func (m model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		switch msg.String() {
		case "ctrl+c", "q":
			return m, tea.Quit
		case "tab":
			m.mode = (m.mode + 1) % len(modes)
		case "enter":
			if m.running || strings.TrimSpace(m.input.Value()) == "" {
				return m, nil
			}
			mode := modes[m.mode]
			if mode != "passive" && mode != "safe" && !m.confirmed {
				// first enter on an active/aggressive mode = confirm it
				m.confirmed = true
				m.err = fmt.Sprintf("mode %q performs active testing â€” press Enter again to confirm you are authorized to test %s", mode, strings.TrimSpace(m.input.Value()))
				return m, nil
			}
			m.running = true
			m.err = ""
			m.events = nil
			m.findings = nil
			m.bus = &core.EventBus{}
			target := strings.TrimSpace(m.input.Value())
			go m.run(target, mode, make(chan os.Signal, 1))
			go m.drain()
			return m, listenFor(m.msgs)
		}
	case eventMsg:
		m.events = append(m.events, msg.line)
		if len(m.events) > 12 {
			m.events = m.events[len(m.events)-12:]
		}
		return m, listenFor(m.msgs)
	case findingMsg:
		m.findings = append(m.findings, msg.line)
		return m, listenFor(m.msgs)
	case doneMsg:
		m.running = false
		if msg.err != "" {
			m.err = msg.err
		}
		return m, listenFor(m.msgs)
	}
	var cmd tea.Cmd
	m.input, cmd = m.input.Update(msg)
	return m, cmd
}

// drain forwards bus events into view messages.
func (m *model) drain() {
	ch := m.bus.Subscribe(256)
	for ev := range ch {
		switch ev.Kind {
		case core.EventModuleStart:
			m.msgs <- eventMsg{line: "â–¶ " + ev.Module}
		case core.EventModuleDone:
			m.msgs <- eventMsg{line: "âœ” " + ev.Module}
		case core.EventModuleError:
			m.msgs <- eventMsg{line: "âœ– " + ev.Module + ": " + ev.Message}
		case core.EventProgress:
			m.msgs <- eventMsg{line: "Â· " + ev.Message}
		case core.EventFinding:
			if f, ok := ev.Data["finding"].(*core.Finding); ok {
				m.msgs <- findingMsg{line: fmt.Sprintf("%-8s %.0f%%  %s", strings.ToUpper(string(f.Severity)), f.Confidence*100, f.Title)}
			}
		case core.EventScanFinish:
			m.msgs <- doneMsg{err: ""}
		case core.EventScanError:
			m.msgs <- doneMsg{err: ev.Message}
		}
	}
	m.msgs <- doneMsg{err: ""} // channel closed: scan goroutine finished
}

// run executes the scan against the store. The scan context is tied to
// the TUI's quit signal (audit H-6: quitting must stop network activity),
// and active/aggressive modes are permission-gated like the CLI/web.
func (m *model) run(target, mode string, stop <-chan os.Signal) {
	bus := m.bus
	settings := core.DefaultSettings()
	settings.Target = target
	settings.Mode = core.Mode(mode)
	if err := settings.Valid(); err != nil {
		m.msgs <- doneMsg{err: err.Error()}
		return
	}
	// permission gate (audit H-6): active/aggressive modes in the TUI
	// previously required nothing â€” now they need explicit confirmation
	if mode != "passive" && mode != "safe" && !m.confirmed {
		m.msgs <- doneMsg{err: fmt.Sprintf("mode %q performs active testing â€” set RMW_PERMISSION=1 or use the CLI/web with permission confirmation", mode)}
		return
	}
	client, err := httpclient.New(&settings)
	if err != nil {
		m.msgs <- doneMsg{err: err.Error()}
		return
	}
	scanID := uuid.NewString()
	pre := &core.ScanResult{ID: scanID, Target: target, Mode: mode, Status: "running",
		Settings: map[string]string{"runner": "tui"}}
	if err := m.store.CreateScan(pre); err != nil {
		m.msgs <- doneMsg{err: err.Error()}
		return
	}
	// persist progress + heartbeat while the scan runs
	watchCtx, watchCancel := context.WithCancel(context.Background())
	defer watchCancel()
	go core.WatchRequests(watchCtx, bus, 10*time.Second, func(n int64) {
		_ = m.store.UpdateScanRequests(scanID, n)
	})
	// user templates from the default dirs join the registry
	registry := engine.DefaultRegistry()
	if tmpls, _ := templates.Load(templates.DefaultDirs()...); len(tmpls) > 0 {
		for _, t := range tmpls {
			registry = append(registry, templates.TemplateModule{T: t})
		}
	}

	eng := &core.Engine{
		Registry: registry,
		Bus:      bus,
		Client:   client,
		Finder: &detection.Sink{
			Store:        m.store,
			ScanID:       scanID,
			Bus:          bus,
			VerifyRounds: settings.VerifyRounds,
			Triage:       m.store,
		},
		Assets: &tuiAssetSink{store: m.store, scanID: scanID},
	}
	eng.ScanID = scanID

	bus.Publish(core.Event{Kind: core.EventScanStart, ScanID: scanID, Message: target})
	scanCtx, scanCancel := context.WithCancel(context.Background())
	go func() {
		<-stop // TUI quit must cancel the scan (audit H-6)
		scanCancel()
	}()
	result, err := eng.Run(scanCtx, &settings)
	scanCancel()
	if err != nil {
		_ = m.store.FinishScan(scanID, "failed")
		m.msgs <- doneMsg{err: err.Error()}
		return
	}
	_ = m.store.UpdateScanRequests(scanID, result.Requests)
	_ = m.store.FinishScan(result.ID, result.Status)
	bus.Publish(core.Event{Kind: core.EventScanFinish, ScanID: scanID, Message: result.Status})
}

type tuiAssetSink struct {
	store  *storage.Store
	scanID string
}

func (a *tuiAssetSink) AddAsset(ctx context.Context, mc *core.ModuleContext, asset core.Asset) error {
	return a.store.AddAsset(a.scanID, asset)
}

func (m model) View() string {
	var b strings.Builder
	b.WriteString(titleStyle.Render("Roast My Website â€” v2 console") + "\n")
	b.WriteString(mutedStyle.Render("enter to scan Â· tab to change mode Â· q to quit") + "\n\n")
	b.WriteString(m.input.View())
	b.WriteString("  " + goodStyle.Render("["+modes[m.mode]+"]"))
	if m.running {
		b.WriteString("  " + mutedStyle.Render("scanningâ€¦"))
	}
	if m.err != "" {
		b.WriteString("\n" + errStyle.Render(m.err))
	}
	if len(m.events) > 0 {
		b.WriteString("\n\n" + mutedStyle.Render("modules:"))
		b.WriteString("\n" + strings.Join(m.events, "\n"))
	}
	if len(m.findings) > 0 {
		b.WriteString("\n\n" + titleStyle.Render(fmt.Sprintf("findings (%d)", len(m.findings))))
		for _, f := range m.findings {
			b.WriteString("\n  " + f)
		}
	}
	b.WriteString("\n\n" + mutedStyle.Render(time.Now().Format("15:04:05")))
	return b.String()
}

// Run starts the TUI over the given store.
func Run(st *storage.Store) error {
	_, err := tea.NewProgram(initialModel(st), tea.WithAltScreen()).Run()
	return err
}
