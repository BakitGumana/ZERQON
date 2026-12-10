package tools

// One-line model-facing descriptions for the tool catalog. Describe()
// carries the JSON schema; Summary() is the sentence the exploiter's prompt
// shows next to the tool name. Kept in one file so the catalog voice stays
// consistent and an audit can read the whole vocabulary at once.

// Summarizer is implemented by tools that carry a catalog description.
type Summarizer interface {
	Summary() string
}

func (h *HTTP) Summary() string        { return "send one raw HTTP request (any method, custom headers/body) to the gated target" }
func (w *WebFetch) Summary() string    { return "fetch a URL and return readable text (tags stripped)" }
func (f *Files) Summary() string       { return "read, write and list files inside this task's directory" }
func (a *AskOperator) Summary() string { return "ask the operator a question and wait for the answer" }
func (b *Bash) Summary() string        { return "run a command array in the disposable worker container (sandboxed, no shell wrapping)" }
