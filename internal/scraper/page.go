package scraper

import "time"

// Page is the per-page digest — everything the scraper extracted from one
// fetched document. It is stored as JSON (without the HTML body) and is
// what the console's page table and drawer render. Provenance rule: every
// extracted item carries its source URL by construction (the page it came
// from), and free-text context where it matters (emails, phones, comments).
type Page struct {
	URL             string            `json:"url"`
	Kind            string            `json:"kind"` // content | spa-shell | login | json | waf-empty | error | asset
	Code            int               `json:"code"`
	Title           string            `json:"title,omitempty"`
	MetaDesc        string            `json:"meta_description,omitempty"`
	OG              map[string]string `json:"og,omitempty"`
	Headings        []Heading         `json:"headings,omitempty"`
	TextLen         int               `json:"text_length"`
	TextSHA         string            `json:"text_sha256,omitempty"`
	Links           []Link            `json:"links,omitempty"`
	Images          []string          `json:"images,omitempty"`
	Forms           []Form            `json:"forms,omitempty"`
	Selects         []Field           `json:"selects,omitempty"` // page-level selects: JS-driven pages have no <form>
	Tables          []Table           `json:"tables,omitempty"`
	Comments        []string          `json:"comments,omitempty"`
	Emails          []PII             `json:"emails,omitempty"`
	Phones          []PII             `json:"phones,omitempty"`
	Socials         []string          `json:"socials,omitempty"`
	Scripts         []string          `json:"scripts,omitempty"`          // same-host JS found on the page
	ExternalScripts []string          `json:"external_scripts,omitempty"` // off-host <script src>: recorded, fetched only when same-site
	Manifest        string            `json:"manifest,omitempty"`         // rel=manifest URL if present
	HTMLLen         int               `json:"html_length"`
	FetchedAt       time.Time         `json:"fetched_at"`
}

// Table is one HTML table's shape: the first row's cells become the
// headers when they are <th>, otherwise data rows carry positional
// column names. The harvester turns rows into records; a databank is
// mostly tables, and the digest used to skip them entirely.
type Table struct {
	Headers []string   `json:"headers,omitempty"`
	Rows    [][]string `json:"rows,omitempty"`
	Trunc   bool       `json:"truncated,omitempty"` // row cap hit
	thFirst bool       `json:"-"`                   // first row was <th> cells
}

// Heading is one h1-h6 with its level.
type Heading struct {
	Level int    `json:"level"`
	Text  string `json:"text"`
}

// Link is one anchor. Kind: page | asset | mailto | tel | social.
// Internal marks same-host links (the only ones Stage A follows).
type Link struct {
	Href     string `json:"href"`
	Text     string `json:"text,omitempty"`
	Kind     string `json:"kind"`
	Internal bool   `json:"internal"`
}

// Form is one <form> with its declared fields.
type Form struct {
	Action string  `json:"action,omitempty"`
	Method string  `json:"method,omitempty"`
	Fields []Field `json:"fields,omitempty"`
}

// Field is one form control (input/select/textarea). A select also
// carries its options — on databanks and old PHP apps a dropdown IS the
// item list, and the collection stage enumerates it.
type Field struct {
	Name     string         `json:"name"`
	Type     string         `json:"type,omitempty"`
	Required bool           `json:"required,omitempty"`
	Options  []SelectOption `json:"options,omitempty"`
}

// SelectOption is one <option>: the value templates substitute and the
// label the operator reads.
type SelectOption struct {
	Value string `json:"value"`
	Label string `json:"label,omitempty"`
}

// PII is a personally-identifying literal with its context. Full values
// are served to the UI by decision (visible in UI); every export runs the
// redaction pass before leaving the process.
type PII struct {
	Value   string `json:"value"`
	Context string `json:"context,omitempty"`
}

// page-kind constants.
const (
	kindContent  = "content"
	kindShell    = "spa-shell"
	kindLogin    = "login"
	kindJSON     = "json"
	kindWAFEmpty = "waf-empty"
	kindError    = "error"
	kindAsset    = "asset"
	// kindChallenge is a bot-mitigation interstitial (Vercel/Cloudflare): a
	// wall, not a login page and not an empty site.
	kindChallenge = "challenge"
)

// Ctx is a string found in a bundle with surrounding context — the
// provenance rule from the methodology (URL + exact match + window).
type Ctx struct {
	Value   string `json:"value"`
	Kind    string `json:"kind"` // path | origin | callsite | entity | route | chunk
	Context string `json:"context,omitempty"`
}
