package scraper

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
	"time"

	"net/url"

	"golang.org/x/net/html"
)

// emailRe is deliberately plain: the UI shows full values and the operator
// judges, exports redact. Context windows are kept for provenance.
var emailRe = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)

// phoneRe is conservative: requires a leading + or a bracketed area code
// or clear separator groups, then 9-15 digits total — enough to skip
// versions, dates and IDs that plain digit runs would match.
var phoneRe = regexp.MustCompile(`(?:\+[0-9][0-9()\-\s.]{8,}[0-9])|(?:\([0-9]{2,4}\)[0-9()\-\s.]{6,}[0-9])`)

var socialHosts = []string{
	"twitter.com", "x.com", "facebook.com", "linkedin.com", "instagram.com",
	"youtube.com", "github.com", "t.me", "telegram.me", "tiktok.com",
	"reddit.com", "discord.gg", "discord.com", "wa.me", "pinterest.com",
}

var skipTextTags = map[string]bool{
	"script": true, "style": true, "noscript": true, "template": true, "svg": true,
}

// extractPage parses one HTML document into a digest. base is the page URL
// used to resolve relative references.
func extractPage(body []byte, base *url.URL) *Page {
	p := &Page{
		URL:       base.String(),
		OG:        map[string]string{},
		HTMLLen:   len(body),
		FetchedAt: time.Now(),
	}
	root, err := html.Parse(strings.NewReader(string(body)))
	if err != nil {
		// x/net/html never fails on real input, but degrade honestly
		p.TextLen = len(body)
		return p
	}

	var text strings.Builder
	seenEmail := map[string]bool{}
	seenPhone := map[string]bool{}
	seenLink := map[string]bool{}
	seenImg := map[string]bool{}
	seenScript := map[string]bool{}
	seenExternalScript := map[string]bool{}
	seenSocial := map[string]bool{}

	// walk processes one node; formCtx is non-nil while inside a <form>,
	// tableCtx/rowCtx while inside a <table>/<tr>, selCtx inside a
	// <select>. Passing context as parameters (not closure state) makes
	// nesting scope correctly: a table inside a cell pauses the outer row
	// until the recursion returns.
	var walk func(n *html.Node, form *Form, table *Table, row *[]string, sel *Field)
	walk = func(n *html.Node, form *Form, table *Table, row *[]string, sel *Field) {
		switch n.Type {
		case html.CommentNode:
			c := strings.TrimSpace(n.Data)
			if c != "" {
				if len(c) > 200 {
					c = c[:200] + "…"
				}
				p.Comments = append(p.Comments, c)
			}
		case html.ElementNode:
			tag := strings.ToLower(n.Data)
			switch tag {
			case "script", "style", "noscript", "template", "svg":
				// record script srcs, but never walk into skip-tags for text
				if tag == "script" {
					if src := attr(n, "src"); src != "" {
						if u := sameHostURL(base, src); u != nil {
							if !seenScript[u.String()] {
								seenScript[u.String()] = true
								p.Scripts = append(p.Scripts, u.String())
							}
						} else if a := absoluteURL(base, src); a != nil && !seenExternalScript[a.String()] {
							// off-host: recorded for provenance; the bundle
							// walk fetches it only when it shares the
							// registrable domain (CDN case).
							seenExternalScript[a.String()] = true
							p.ExternalScripts = append(p.ExternalScripts, a.String())
						}
					}
				}
				return
			case "title":
				p.Title = strings.TrimSpace(nodeText(n))
				return
			case "meta":
				name := strings.ToLower(attr(n, "name"))
				prop := strings.ToLower(attr(n, "property"))
				content := attr(n, "content")
				switch {
				case name == "description":
					p.MetaDesc = content
				case strings.HasPrefix(prop, "og:"):
					p.OG[strings.TrimPrefix(prop, "og:")] = content
				}
			case "h1", "h2", "h3", "h4", "h5", "h6":
				lvl := int(tag[1] - '0')
				if t := strings.TrimSpace(nodeText(n)); t != "" {
					p.Headings = append(p.Headings, Heading{Level: lvl, Text: truncate(t, 160)})
				}
			case "a":
				href := attr(n, "href")
				if href != "" {
					// store the RESOLVED absolute URL: the digest is the
					// provenance record, and the crawl queue consumes it
					// directly (raw relative hrefs once leaked in as
					// hostless "URLs" and got fetched/failing)
					if ru, rerr := base.Parse(href); rerr == nil {
						l := classifyLink(base, ru.String(), strings.TrimSpace(nodeText(n)))
						key := l.Href + "|" + l.Kind
						if !seenLink[key] {
							seenLink[key] = true
							p.Links = append(p.Links, l)
						}
					}
				}
			case "img":
				if src := attr(n, "src"); src != "" {
					if u := sameHostURL(base, src); u != nil && !seenImg[u.String()] {
						seenImg[u.String()] = true
						p.Images = append(p.Images, u.String())
					}
				}
			case "form":
				f := Form{
					Action: strings.TrimSpace(attr(n, "action")),
					Method: strings.ToUpper(strings.TrimSpace(attr(n, "method"))),
				}
				p.Forms = append(p.Forms, f)
				form = &p.Forms[len(p.Forms)-1]
			case "table":
				if len(p.Tables) < maxTablesPerPage {
					p.Tables = append(p.Tables, Table{})
					table = &p.Tables[len(p.Tables)-1]
					row = nil
				} else {
					table, row = nil, nil // over cap: keep walking, stop recording
				}
			case "tr":
				if table != nil && len(table.Rows) < maxRowsPerTable {
					table.Rows = append(table.Rows, nil)
					row = &table.Rows[len(table.Rows)-1]
				} else if table != nil {
					table.Trunc = true
					row = nil
				}
			case "td", "th":
				if row != nil && len(*row) < maxColsPerRow {
					cell := truncate(strings.Join(strings.Fields(nodeText(n)), " "), maxCellLen)
					*row = append(*row, cell)
					if tag == "th" && table != nil && len(table.Rows) == 1 {
						table.thFirst = true
					}
					// cell boundary in the page text stream: without a
					// separator, the last word of one cell fuses with the
					// first of the next and the email regex harvests
					// "Title registrar@x.test" as one address
					text.WriteByte(' ')
				}
			case "select":
				// a select is a form field AND an item list: capture the
				// options so the collection stage can enumerate them.
				// Recorded at PAGE level — JS-driven pages (printexam.php)
				// carry bare selects with no <form> around them.
				name := attr(n, "name")
				if name == "" {
					name = attr(n, "id")
				}
				if name != "" {
					p.Selects = append(p.Selects, Field{Name: name, Type: "select"})
					sel = &p.Selects[len(p.Selects)-1]
					if form != nil {
						form.Fields = append(form.Fields, Field{Name: name, Type: "select"})
					}
				}
			case "option":
				if sel != nil && len(sel.Options) < maxSelectOptions {
					label := strings.TrimSpace(nodeText(n))
					v := strings.TrimSpace(attr(n, "value"))
					if v == "" && !hasAttr(n, "value") {
						// text-as-value selects: the label IS the value.
						// An explicit empty value is a placeholder and
						// stays empty.
						v = label
					}
					sel.Options = append(sel.Options, SelectOption{
						Value: truncate(v, 100),
						Label: truncate(label, 100),
					})
				}
			case "input", "textarea":
				if form != nil {
					name := attr(n, "name")
					if name == "" {
						// JS-driven logins key off element ids, not names
						// (index.php reads getElementById("password")) — a
						// control with only an id is still a form field,
						// and a password one is still a credential gate
						name = attr(n, "id")
					}
					if name != "" {
						typ := strings.ToLower(attr(n, "type"))
						if typ == "" {
							if tag == "select" {
								typ = "select"
							} else if tag == "textarea" {
								typ = "textarea"
							} else {
								typ = "text"
							}
						}
						form.Fields = append(form.Fields, Field{
							Name:     name,
							Type:     typ,
							Required: hasAttr(n, "required") || attr(n, "aria-required") == "true",
						})
					}
				}
			case "link":
				if strings.EqualFold(attr(n, "rel"), "manifest") {
					if h := attr(n, "href"); h != "" {
						if u := sameHostURL(base, h); u != nil {
							p.Manifest = u.String()
						}
					}
				}
			}
		case html.TextNode:
			if n.Parent != nil && !skipTextTags[strings.ToLower(n.Parent.Data)] {
				text.WriteString(n.Data)
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c, form, table, row, sel)
		}
	}
	walk(root, nil, nil, nil, nil)

	// header promotion: a first row of <th> cells names the columns
	for i := range p.Tables {
		t := &p.Tables[i]
		if t.thFirst && len(t.Rows) > 1 {
			t.Headers = t.Rows[0]
			t.Rows = t.Rows[1:]
		}
	}

	// text stats + contact harvesting
	raw := strings.Join(strings.Fields(text.String()), " ")
	p.TextLen = len(raw)
	sum := sha256.Sum256([]byte(raw))
	p.TextSHA = hex.EncodeToString(sum[:8])

	for _, m := range emailRe.FindAllString(raw, -1) {
		if !seenEmail[m] {
			seenEmail[m] = true
			p.Emails = append(p.Emails, PII{Value: m, Context: around(raw, m, 40)})
		}
	}
	for _, m := range phoneRe.FindAllString(raw, -1) {
		if digits := countDigits(m); digits >= 9 && digits <= 15 && !seenPhone[m] {
			seenPhone[m] = true
			p.Phones = append(p.Phones, PII{Value: strings.TrimSpace(m), Context: around(raw, m, 40)})
		}
	}
	// mailto/tel anchors are contacts even when the text copy differs
	for _, l := range p.Links {
		switch l.Kind {
		case "mailto":
			addr := strings.TrimPrefix(strings.ToLower(l.Href), "mailto:")
			if i := strings.Index(addr, "?"); i >= 0 {
				addr = addr[:i]
			}
			if addr != "" && !seenEmail[addr] {
				seenEmail[addr] = true
				p.Emails = append(p.Emails, PII{Value: addr, Context: "mailto link"})
			}
		case "social":
			if !seenSocial[l.Href] {
				seenSocial[l.Href] = true
				p.Socials = append(p.Socials, l.Href)
			}
		}
	}
	return p
}

// classifyLink sorts an anchor into page | asset | mailto | tel | social
// and flags whether it stays on the scrape's host.
func classifyLink(base *url.URL, href, text string) Link {
	l := Link{Href: href, Text: truncate(text, 120)}
	lower := strings.ToLower(href)
	switch {
	case strings.HasPrefix(lower, "mailto:"):
		l.Kind = "mailto"
		return l
	case strings.HasPrefix(lower, "tel:"):
		l.Kind = "tel"
		return l
	case strings.HasPrefix(lower, "javascript:") || strings.HasPrefix(lower, "data:") || strings.HasPrefix(lower, "#"):
		l.Kind = "asset"
		return l
	}
	u, err := base.Parse(href)
	if err != nil {
		l.Kind = "asset"
		return l
	}
	host := strings.ToLower(u.Hostname())
	for _, s := range socialHosts {
		if host == s || strings.HasSuffix(host, "."+s) {
			l.Kind = "social"
			return l
		}
	}
	l.Internal = u.Host == base.Host
	if !l.Internal {
		l.Kind = "asset" // external link: recorded, never fetched
		return l
	}
	// same-host: pages vs static assets by extension
	path := strings.ToLower(u.Path)
	for _, ext := range []string{".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".woff", ".woff2", ".ttf", ".pdf", ".zip", ".mp4", ".webm", ".json", ".psd", ".sql", ".bak"} {
		if strings.HasSuffix(path, ext) {
			l.Kind = "asset"
			return l
		}
	}
	l.Kind = "page"
	return l
}

// attr returns the attribute value (case-insensitive key).
func attr(n *html.Node, key string) string {
	for _, a := range n.Attr {
		if strings.EqualFold(a.Key, key) {
			return a.Val
		}
	}
	return ""
}

// hasAttr reports attribute PRESENCE — boolean attributes like `required`
// parse with an empty value, so attr() alone cannot see them.
func hasAttr(n *html.Node, key string) bool {
	for _, a := range n.Attr {
		if strings.EqualFold(a.Key, key) {
			return true
		}
	}
	return false
}

// nodeText collects direct+descendant text of a node (small nodes only in
// practice: titles, headings, anchors).
func nodeText(n *html.Node) string {
	var b strings.Builder
	var walk func(*html.Node)
	walk = func(c *html.Node) {
		if c.Type == html.TextNode {
			b.WriteString(c.Data)
		}
		for d := c.FirstChild; d != nil; d = d.NextSibling {
			walk(d)
		}
	}
	walk(n)
	return b.String()
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// around returns a context window around the match for provenance.
func around(haystack, needle string, w int) string {
	i := strings.Index(haystack, needle)
	if i < 0 {
		return ""
	}
	lo, hi := i-w, i+len(needle)+w
	if lo < 0 {
		lo = 0
	}
	if hi > len(haystack) {
		hi = len(haystack)
	}
	return haystack[lo:hi]
}

func countDigits(s string) int {
	n := 0
	for _, r := range s {
		if r >= '0' && r <= '9' {
			n++
		}
	}
	return n
}
