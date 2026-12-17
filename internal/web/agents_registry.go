package web

// Agent registry (gap-closure G2.3): the engine's built-in agent cast plus
// the shared tool catalog, read-only. Custom agents and per-agent prompt
// overrides land with the chat stack (G4) — this page documents what runs
// today and keeps the sidebar's Agents entry meaningful for the v2 engine.

import (
	"encoding/json"
	"net/http"

	"github.com/IloveSinigang666/zerqon/internal/agent"
	"github.com/IloveSinigang666/zerqon/internal/tools"
)

type agentDescriptor struct {
	Key         string `json:"key"`
	Name        string `json:"name"`
	BuiltIn     bool   `json:"builtin"`
	Description string `json:"description"`
	Tools       int    `json:"tools"`
}

// builtinAgents mirrors the engine's actual cast (rebuild plan invariants
// 1–2, P1 mechanics). Every agent shares the standard toolset today; per-agent
// toolsets arrive with the capability ledger.
func builtinAgents(toolCount int) []agentDescriptor {
	return []agentDescriptor{
		{
			Key: "planner", Name: "Planner", BuiltIn: true,
			Description: "The only intent generator. Reads the graph overview, coverage and queue, then decides: set goals, add intents, prove the goal. Workers never invent direction (invariant 1).",
			Tools:       toolCount,
		},
		{
			Key: "worker", Name: "Work Agent", BuiltIn: true,
			Description: "Claims exactly one intent, executes it through the policy pipeline (sandbox for commands), writes raw observations back to the graph, then stops (invariant 2).",
			Tools:       toolCount,
		},
		{
			Key: "retester", Name: "Finding Retester", BuiltIn: true,
			Description: "Re-runs a finding's proof in a fresh sandbox: still_reproducible | fixed | cannot_confirm. Auto-closes fixed findings while preserving the original evidence (P2 lifecycle).",
			Tools:       toolCount,
		},
		{
			Key: "mainagent", Name: "Human-in-the-loop Agent", BuiltIn: true,
			Description: "Bridges operator steering into the run: ask_operator is deny-closed, operator answers and high-priority hints enter the task context (P5 ask_operator + steering API).",
			Tools:       toolCount,
		},
	}
}

func (s *Server) registerAgentsRegistry(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v2/agents", s.v2AgentsRegistry)
}

// v2AgentsRegistry returns the built-in cast + the standard tool catalog,
// plus BOTH tiers' capabilities (chat vs autonomous) so the registry screen
// can show what each tier can actually call - plain summaries, not just the
// model schemas.
func (s *Server) v2AgentsRegistry(w http.ResponseWriter, r *http.Request) {
	deps := s.v2()
	if deps == nil {
		s.v2Unavailable(w)
		return
	}
	registry, err := tools.Standard()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	chatCaps := registry.Capabilities()
	if chatReg, cerr := tools.ChatKit(); cerr == nil {
		// The same hidden-tool filter the chat loop applies to its model
		// catalog: the panel must show what the chat model can CALL.
		hidden := agent.ChatHiddenTools()
		chatCaps = chatCaps[:0:0]
		for _, c := range chatReg.Capabilities() {
			if !hidden[c.Name] {
				chatCaps = append(chatCaps, c)
			}
		}
	}
	autonomousCaps := registry.Capabilities()
	if offReg, oerr := tools.Offensive(); oerr == nil {
		autonomousCaps = offReg.Capabilities()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"agents": builtinAgents(registry.Count()),
		"tools":  json.RawMessage(registry.Describe()),
		"tiers": map[string]any{
			"chat":       chatCaps,
			"autonomous": autonomousCaps,
		},
		"heavy": tools.HeavyImageSelected(),
	})
}
