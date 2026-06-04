package email

import (
	"bytes"
	"embed"
	"fmt"
	htmltpl "html/template"
	texttpl "text/template"
)

// Templates live in `templates/` as <event>.{txt,html} pairs. We embed them
// at build time so a stripped container image still has them.
//
// IMPORTANT — escaping policy: HTML files are rendered with html/template
// (auto-escapes every {{.X}} into safe HTML), text files with text/template
// (no escaping needed — content is rendered as-is into plaintext). Per
// ADR-0007 + spec §2 / lessons.md, NEVER use html/template.HTML to mark a
// value as trusted — even the redacted matched_hint goes through normal
// {{.MatchedHint}} interpolation. Auto-escape is non-negotiable here.
//
//go:embed templates/*.txt templates/*.html
var tmplFS embed.FS

// renderText renders a text-template by name with data, returning the body.
func renderText(name string, data interface{}) (string, error) {
	t, err := texttpl.ParseFS(tmplFS, "templates/"+name+".txt")
	if err != nil {
		return "", fmt.Errorf("email: parse text template %q: %w", name, err)
	}
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, name+".txt", data); err != nil {
		return "", fmt.Errorf("email: exec text template %q: %w", name, err)
	}
	return buf.String(), nil
}

// renderHTML renders an html-template by name with data. html/template's
// context-aware auto-escape ensures matched_hint / control_id / IP / UA /
// any user-supplied value is escaped before it lands in the body.
func renderHTML(name string, data interface{}) (string, error) {
	t, err := htmltpl.ParseFS(tmplFS, "templates/"+name+".html")
	if err != nil {
		return "", fmt.Errorf("email: parse html template %q: %w", name, err)
	}
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, name+".html", data); err != nil {
		return "", fmt.Errorf("email: exec html template %q: %w", name, err)
	}
	return buf.String(), nil
}
