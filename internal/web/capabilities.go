package web

// The capabilities surface (operator request): nothing told the operator
// what the AI can actually call. This endpoint renders the CHAT tier's real
// registry (ChatKit) - the exact set a chat turn registers, including the
// heavy tier-3 tools only when the heavy worker image is selected - so the
// console's panel can never drift from what the model gets. The engine
// tiers ride the agent registry (tiers field).

import (
	"net/http"

	"github.com/IloveSinigang666/zerqon/internal/agent"
	"github.com/IloveSinigang666/zerqon/internal/skills"
	"github.com/IloveSinigang666/zerqon/internal/tools"
)

func (s *Server) registerCapabilities(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v2/chat/capabilities", s.v2ChatCapabilities)
}

// v2ChatCapabilities lists the chat tier's callable tools with plain
// one-line summaries and risk grades. The SAME filter the chat loop applies
// to its model catalog runs here (ask_operator and webfetch are hidden in
// chat), so the panel lists what the model can actually call - no more, no
// less.
func (s *Server) v2ChatCapabilities(w http.ResponseWriter, r *http.Request) {
	registry, err := tools.ChatKit()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// load_skill rides a turn's registry when skill packs are installed -
	// mirror that condition here so the panel cannot drift from what the
	// model actually gets (the findings tool stays turn-only: it needs the
	// session's workspace).
	if skStore, serr := skills.Load(skills.DirFromEnv()); serr == nil && skStore.Count() > 0 {
		if err := registry.Register(&tools.SkillTool{Store: skStore}, true); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	hidden := agent.ChatHiddenTools()
	caps := registry.Capabilities()
	callable := caps[:0:0]
	for _, c := range caps {
		if !hidden[c.Name] {
			callable = append(callable, c)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"tools":    callable,
		"heavy":    tools.HeavyImageSelected(),
		"in_build": registry.Count(),
	})
}
