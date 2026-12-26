package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	goruntime "runtime"
	"strings"

	"github.com/1sec-project/1sec/internal/modules/aiengine"
	"syscall"
	"time"
)

const consoleHelp = `Explore local command help without contacting the engine.
Type a command, topic or flag to filter as you go. / opens search.
Try setup --plan, doctor --plan, rules-only or dashboard reporting help.
For command help or flags, try 'help status' or 'alerts --severity'.
Tab or Left/Right switches available tabs.
Use Up/Down to navigate, Enter to open, Esc to go back and ? for keyboard help.
Ctrl+U clears a search. Ctrl+C quits. /theme opens the theme tab.
Enter opens command help without running the command.
Mono follows terminal colors. Ocean suits dark terminals and Paper suits light ones.
Themes last for this session. NO_COLOR and --no-color override themes.
An interactive terminal is required. For live data use 1sec dashboard.`

type consoleTab int

const (
	commandsTab consoleTab = iota
	providersTab
	themesTab
)

type consoleRow struct{ name, label, hint, page, keywords string }

var consoleThemes = []consoleRow{
	{name: "ocean", label: "Ocean", hint: "Cool cyan for dark terminals"},
	{name: "paper", label: "Paper", hint: "Deep blue for light terminals"},
	{name: "mono", label: "Mono", hint: "Uses your terminal colors"},
}

type consoleState struct {
	tabs          [3][]consoleRow
	tab           consoleTab
	query, theme  string
	providerScope string
	noColor       bool
	selected      string
	scroll        int
	doc           string
}

// The ordinary CLI never requests provider settings, credentials or status.
func newConsole(args []string, noColor bool) (*consoleState, error) {
	return newConsoleWithProviderSnapshot(args, noColor, nil)
}

// Populate the search index once from built-in help and the optional typed
// snapshot. There is no command callback, credential or API client.
func newConsoleWithProviderSnapshot(args []string, noColor bool, snapshot *consoleProviderSnapshot) (*consoleState, error) {
	s := &consoleState{theme: "mono", noColor: noColor}
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--no-color":
			s.noColor = true
		case args[i] == "--theme" && i+1 < len(args):
			i++
			s.theme = args[i]
		case strings.HasPrefix(args[i], "--theme="):
			s.theme = strings.TrimPrefix(args[i], "--theme=")
		default:
			return nil, errors.New("expected --theme ocean|paper|mono or --no-color")
		}
	}
	if s.theme != "ocean" && s.theme != "paper" && s.theme != "mono" {
		return nil, errors.New("choose ocean, paper or mono")
	}
	s.tabs[themesTab] = consoleThemes
	s.tabs[providersTab], s.providerScope = consoleProviders(snapshot)
	s.tabs[commandsTab] = []consoleRow{
		{name: "help", label: "/help", hint: "Keyboard shortcuts", page: consoleHelp},
		{name: "theme", label: "/theme", hint: "Change the session theme"},
	}
	if len(s.tabs[providersTab]) != 0 {
		s.tabs[commandsTab] = append(s.tabs[commandsTab],
			consoleRow{name: "providers", label: "/providers", hint: "Read admitted provider status"},
			consoleRow{name: "ai-setup", label: "AI setup help", hint: "Read about admitted settings", page: consoleAdmittedAIHelp},
		)
		for _, admitted := range s.tabs[providersTab] {
			admitted.label = "/" + admitted.name
			s.tabs[commandsTab] = append(s.tabs[commandsTab], admitted)
		}
	}
	var remaining []consoleRow
	for _, c := range commandCatalog {
		if c.name == "help" || c.name == "console" {
			continue
		}
		var b strings.Builder
		plain := func(v string) string { return v }
		if !renderCommandHelp(c.name, func(f string, args ...any) (int, error) { return fmt.Fprintf(&b, f, args...) }, plain, plain) {
			fmt.Fprintf(&b, "1sec %s\n\n%s", c.name, c.description)
		}
		row := consoleRow{name: c.name, label: "/" + c.name, hint: c.description, page: b.String()}
		if known := readUpdateMemory().Latest; c.name == "update" && known != "" && isNewer(known, version) {
			// The console stays offline: this is what the last lookup found.
			row.hint = "1-SEC " + strings.TrimPrefix(known, "v") + " is available"
			row.page = renderUpdateCard(version, known, goruntime.GOOS, 60, false) + row.page
		}
		switch c.name {
		case "status", "alerts", "dashboard", "setup", "doctor":
			s.tabs[commandsTab] = append(s.tabs[commandsTab], row)
		default:
			remaining = append(remaining, row)
		}
	}
	s.tabs[commandsTab] = append(s.tabs[commandsTab], consoleFeatureGuides...)
	s.tabs[commandsTab] = append(s.tabs[commandsTab], remaining...)
	return s, nil
}

// Keep exact names ahead of prefixes, summaries and help, with catalog order
// breaking ties. Matching every word also finds names alongside related flags.
func (s *consoleState) matches() []consoleRow {
	query := strings.Join(strings.Fields(s.query), " ")
	searchHelp := s.tab == commandsTab
	if searchHelp {
		query = strings.TrimPrefix(strings.TrimPrefix(query, "1sec "), "help ")
		// A standalone config selector is not a console command. Keep
		// runnable setup examples without indexing them as provider aliases.
		switch consoleProviderRef(query) {
		case consoleLlamaCPP, consoleOllama, consoleLMStudio, consoleMLXLM,
			consoleProviderRef(providerGemini):
			searchHelp = false
		}
	}
	if query == "" {
		return s.tabs[s.tab]
	}
	words := strings.Fields(query)
	var ranked [4][]consoleRow
	for _, r := range s.tabs[s.tab] {
		summary := strings.ToLower(r.name + " " + r.label + " " + r.hint + " " + r.keywords)
		switch {
		case r.name == query || (s.tab == commandsTab && strings.ReplaceAll(r.name, "-", " ") == query):
			ranked[0] = append(ranked[0], r)
		case strings.HasPrefix(r.name, query):
			ranked[1] = append(ranked[1], r)
		case searchHelp && strings.HasPrefix(query, r.name+" ") &&
			consoleMatchWords(summary+" "+strings.ToLower(r.page), words):
			ranked[1] = append(ranked[1], r)
		case consoleMatchWords(summary, words):
			ranked[2] = append(ranked[2], r)
		case searchHelp && consoleMatchWords(summary+" "+strings.ToLower(r.page), words):
			ranked[3] = append(ranked[3], r)
		}
	}
	return append(append(append(ranked[0], ranked[1]...), ranked[2]...), ranked[3]...)
}

func consoleMatchWords(text string, words []string) bool {
	for _, word := range words {
		if !strings.Contains(text, word) {
			return false
		}
	}
	return true
}

func (s *consoleState) cursor(rows []consoleRow) int {
	for i, row := range rows {
		if row.name == s.selected {
			return i
		}
	}
	return 0
}

func (s *consoleState) changeQuery(query string) {
	s.query = query
	if s.selected != "" {
		rows := s.matches()
		if len(rows) == 0 || rows[s.cursor(rows)].name != s.selected {
			s.selected = ""
		}
	}
}

func (s *consoleState) showTab(t consoleTab) {
	s.tab = t
	s.query, s.doc = "", ""
	s.selected, s.scroll = "", 0
}

func (s *consoleState) key(k string) bool {
	switch k {
	case "quit":
		return true
	case "escape":
		switch {
		case s.doc != "":
			s.doc = ""
			s.scroll = 0
		case s.query != "":
			s.query, s.selected = "", ""
		case s.tab != commandsTab:
			s.showTab(commandsTab)
		default:
			return true
		}
	case "next", "previous":
		step := consoleTab(1)
		if k == "previous" {
			step = 2
		}
		next := (s.tab + step) % 3
		if next == providersTab && len(s.tabs[providersTab]) == 0 {
			next = (next + step) % 3
		}
		s.showTab(next)
	case "/":
		s.showTab(commandsTab)
	case "?":
		s.doc = consoleHelp
		s.scroll = 0
	case "clear":
		s.showTab(s.tab)
	case "up", "down":
		d := 1
		if k == "up" {
			d = -1
		}
		if s.doc != "" {
			s.scroll = max(0, s.scroll+d)
			break
		}
		rows := s.matches()
		if n := len(rows); n > 0 {
			s.selected = rows[(s.cursor(rows)+d+n)%n].name
		}
	case "enter":
		if s.doc != "" {
			break
		}
		rows := s.matches()
		if len(rows) == 0 {
			break
		}
		r := rows[s.cursor(rows)]
		switch {
		case s.tab == themesTab:
			if !s.noColor {
				s.theme = r.name
			}
			s.query, s.selected = "", r.name
		case s.tab == commandsTab && r.name == "providers" && len(s.tabs[providersTab]) > 0:
			s.showTab(providersTab)
		case s.tab == commandsTab && r.name == "theme":
			s.showTab(themesTab)
		default:
			s.doc = r.page
			s.scroll = 0
		}
	case "backspace":
		if s.doc == "" && s.query != "" {
			s.changeQuery(s.query[:len(s.query)-1])
		}
	default:
		if s.doc == "" && len(k) == 1 && len(s.query) < 36 && strings.Contains("abcdefghijklmnopqrstuvwxyz0123456789-._ ", strings.ToLower(k)) {
			s.changeQuery(s.query + strings.ToLower(k))
		}
	}
	return false
}

// No fallback to a line-mode shell. Interactive control codes never go to a pipe.
func runConsole(args []string) error {
	if matched, err := runDirectProviderSettings(args, os.Stdout, aiengine.CheckManagedDirectModel); matched {
		return err
	}
	if matched, err := runScopedOpenRouterSettings(args); matched {
		return err
	}
	if isSystemdOpenRouterSettings(args) {
		return runSystemdOpenRouterSettings()
	}
	s, err := newConsole(args, os.Getenv("NO_COLOR") != "")
	if err != nil {
		return err
	}
	return runInteractiveConsole(s.frame, func(_ context.Context, k string) bool { return s.key(k) })
}

func runInteractiveConsole(frame func(int, int) string, key func(context.Context, string) bool) error {
	if os.Getenv("TERM") == "dumb" {
		return errConsoleTTY
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	restore, err := openConsoleTerminal()
	if err != nil {
		return err
	}
	defer restore()
	const open = "\x1b[?1049h\x1b[?25l\x1b[?2004h"
	const closeView = "\x1b[?2004l\x1b[?25h\x1b[?1049l"
	defer io.WriteString(os.Stdout, closeView)
	if _, err = io.WriteString(os.Stdout, open); err != nil {
		return err
	}
	return serveConsole(ctx, os.Stdin, os.Stdout, consoleDimensions, frame, key)
}

var errConsoleTTY = errors.New("interactive terminal required; try 1sec help console")

func (s *consoleState) serve(ctx context.Context, in io.Reader, out io.Writer, size func() (int, int)) error {
	return serveConsole(ctx, in, out, size, s.frame, func(_ context.Context, k string) bool { return s.key(k) })
}

func serveConsole(ctx context.Context, in io.Reader, out io.Writer, size func() (int, int), frame func(int, int) string, key func(context.Context, string) bool) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type consoleRead struct {
		text string
		err  error
	}
	chunks := make(chan consoleRead)
	go func() {
		defer close(chunks)
		var buf [128]byte
		for ctx.Err() == nil {
			n, err := in.Read(buf[:])
			select {
			case chunks <- consoleRead{string(buf[:n]), err}:
			case <-ctx.Done():
				return
			}
			if err != nil || n == 0 {
				return
			}
		}
	}()
	resize := time.NewTicker(250 * time.Millisecond)
	defer resize.Stop()
	var input consoleDecoder
	var pending <-chan time.Time
	width, height := size()
	for {
		if width <= 0 || height <= 0 {
			return errConsoleTTY
		}
		if _, err := io.WriteString(out, frame(width, height)); err != nil {
			return err
		}
	wait:
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-resize.C:
				if w, h := size(); w != width || h != height {
					width, height = w, h
					break wait
				}
			case <-pending:
				pending = nil
				if input.escape == "\x1b" && key(ctx, "escape") {
					return nil
				}
				input.escape = ""
				break wait
			case chunk, ok := <-chunks:
				if !ok {
					return nil
				}
				for i := 0; i < len(chunk.text); i++ {
					if k := input.decode(chunk.text[i]); k != "" && key(ctx, k) {
						return nil
					}
				}
				if chunk.err != nil && !errors.Is(chunk.err, io.EOF) {
					return errors.New("could not read terminal input")
				}
				pending = nil
				if input.escape != "" {
					pending = time.After(95 * time.Millisecond)
				}
				break wait
			}
		}
	}
}
