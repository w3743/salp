package tui

import (
	"context"
	"strings"
)

// FormField defines a single input field in a visual modal dialog.
type FormField struct {
	Key         string
	Label       func(Messages) string
	Placeholder func(Messages) string
	Default     string
	Required    bool
}

// Action is a unified, extensible operation that is automatically surfaced in:
// 1. The module's visual action bar (via Key + Label)
// 2. The Ctrl+K / Enter visual action palette
// 3. The / slash-command autocomplete & help panel (when Slash != "")
type Action struct {
	ID       string
	Key      rune
	Label    func(Messages) string
	Desc     func(Messages) string
	Slash    string
	Usage    string
	Fields   []FormField
	NeedItem bool
	Run      func(ctx context.Context, app *App, values map[string]string) error
}

// Module is the extension point for every built-in component and plugin view in Salp TUI.
// Implementing Module and calling Registry.Register automatically wires the tab bar,
// visual action palette, modal forms, slash commands, and help documentation.
type Module interface {
	ID() string
	Title(m Messages) string
	SlashName() string
	Refresh(ctx context.Context, app *App)
	ItemCount(app *App) int
	Actions(app *App) []Action
	Render(app *App, w, h int) []string
}

// Optional module hooks for keeping action bars and footer hints focused and non-redundant.
type barActionsProvider interface {
	BarActions(app *App) []Action
}

type footerHintProvider interface {
	FooterHint(app *App, m Messages) string
}

// Registry manages all registered TUI modules in display order.
type Registry struct {
	modules []Module
	byID    map[string]int
}

// NewRegistry creates an empty module registry.
func NewRegistry() *Registry {
	return &Registry{byID: make(map[string]int)}
}

// Register appends or replaces a module by ID, enabling clean third-party or built-in extension.
func (r *Registry) Register(mod Module) {
	if idx, ok := r.byID[mod.ID()]; ok {
		r.modules[idx] = mod
		return
	}
	r.byID[mod.ID()] = len(r.modules)
	r.modules = append(r.modules, mod)
}

func (r *Registry) All() []Module { return r.modules }
func (r *Registry) Count() int    { return len(r.modules) }

func (r *Registry) At(idx int) Module {
	if idx < 0 || idx >= len(r.modules) {
		return nil
	}
	return r.modules[idx]
}

func (r *Registry) IndexByID(id string) int {
	if idx, ok := r.byID[strings.ToLower(id)]; ok {
		return idx
	}
	return -1
}

// modalForm holds active state for a visual interactive form dialog.
type modalForm struct {
	title   string
	action  Action
	fields  []FormField
	values  [][]rune
	focused int
	errMsg  string
}

func newModalForm(title string, act Action) *modalForm {
	vals := make([][]rune, len(act.Fields))
	for i, f := range act.Fields {
		if f.Default != "" {
			vals[i] = []rune(f.Default)
		}
	}
	focused := 0
	foundEmptyReq := false
	for i, f := range act.Fields {
		if f.Required && len(vals[i]) == 0 {
			focused = i
			foundEmptyReq = true
			break
		}
	}
	if !foundEmptyReq {
		for i := range act.Fields {
			if len(vals[i]) == 0 {
				focused = i
				break
			}
		}
	}
	return &modalForm{
		title:   title,
		action:  act,
		fields:  act.Fields,
		values:  vals,
		focused: focused,
	}
}

func (f *modalForm) valueMap() map[string]string {
	out := make(map[string]string, len(f.fields))
	for i, field := range f.fields {
		out[field.Key] = strings.TrimSpace(string(f.values[i]))
	}
	return out
}

// paletteState holds active state for the visual Ctrl+K / Enter action menu.
type paletteState struct {
	title   string
	actions []Action
	sel     int
}
