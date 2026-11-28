package naming

import (
	"reflect"
	"strings"
	"sync"
	"unicode"

	"gorm.io/gorm/schema"
)

// modelInfo describes one registered goauth model.
type modelInfo struct {
	key    string       // better-auth model name ("user", "teamMember", ...)
	goName string       // Go struct name ("User", "TeamMember", ...)
	typ    reflect.Type // the struct type
	// logical maps a Go field name to its logical (better-auth) name: the json tag name, else the camel
	// case of the Go name
	logical map[string]string
}

var (
	registryMu sync.RWMutex
	registry   []*modelInfo
)

// Register records a goauth model under its better-auth model name. Model packages call it from init so the
// Namer knows which tables are goauth's and how their fields are named. sample is a pointer to (or a value
// of) the model struct. Registering the same key twice replaces the earlier entry.
func Register(key string, sample any) {
	t := reflect.TypeOf(sample)
	for t.Kind() == reflect.Ptr {
		t = t.Elem()
	}
	info := &modelInfo{key: key, goName: t.Name(), typ: t, logical: map[string]string{}}
	collectFields(t, info.logical)

	registryMu.Lock()
	defer registryMu.Unlock()
	for i, m := range registry {
		if m.key == key {
			registry[i] = info
			return
		}
	}
	registry = append(registry, info)
}

// registered returns a snapshot of the registered models.
func registered() []*modelInfo {
	registryMu.RLock()
	defer registryMu.RUnlock()
	return append([]*modelInfo(nil), registry...)
}

// collectFields fills out with Go field name -> logical name for the (embedded) fields of t.
func collectFields(t reflect.Type, out map[string]string) {
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if f.Anonymous && f.Type.Kind() == reflect.Struct {
			collectFields(f.Type, out)
			continue
		}
		if !f.IsExported() {
			continue
		}
		name := strings.Split(f.Tag.Get("json"), ",")[0]
		if name == "" || name == "-" {
			name = camel(snake(f.Name))
		}
		out[f.Name] = name
	}
}

// snake converts a Go field name with GORM's default rules (acronyms stay together: AAGUID -> aaguid).
func snake(goName string) string {
	return schema.NamingStrategy{}.ColumnName("", goName)
}

// camel converts snake_case to lowerCamelCase (ip_address -> ipAddress); other input is only lower-cased at
// its first letter.
func camel(s string) string {
	parts := strings.Split(s, "_")
	var b strings.Builder
	for i, p := range parts {
		if p == "" {
			continue
		}
		if i == 0 {
			b.WriteString(p)
			continue
		}
		r := []rune(p)
		r[0] = unicode.ToUpper(r[0])
		b.WriteString(string(r))
	}
	out := []rune(b.String())
	if len(out) > 0 {
		out[0] = unicode.ToLower(out[0])
	}
	return string(out)
}
