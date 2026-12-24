package web

// One AI resolver for the advisory passes: the LLM profile registry wins
// when it has usable profiles (the operator's star is an explicit model
// choice); the classic Local AI config (llm.json / env) is the fallback. An
// active profile chain serves even when llm.json's Enabled is false - the
// operator should not have to configure the same provider twice.

import (
	"context"
	"log"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/llm"
	"github.com/IloveSinigang666/zerqon/internal/llmpool"
)

// noAIConfigured is the operator-facing "nothing configured" message.
const noAIConfigured = "no AI configured - activate a profile on the LLM screen or enable Settings → Local AI"

// advisoryClient returns the model the advisory passes talk to. A nil
// client with a nil error means nothing is configured. chain reports that
// the profile registry served the model (feature gates on llm.json's
// Enabled flag then stop applying).
func (s *Server) advisoryClient(cfg llm.Config) (client llm.ChatClient, chain bool, err error) {
	if st := s.llmProfiles(); st != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		pool, perr := poolFromProfiles(ctx, st)
		cancel()
		if perr == nil && len(pool.Profiles()) > 0 {
			return llmpool.NewChainModel(pool), true, nil
		}
		if perr != nil {
			log.Printf("advisory: profile chain unavailable (%v); falling back to the Local AI config", perr)
		}
	}
	if !cfg.Enabled {
		return nil, false, nil
	}
	cfg.Normalize()
	client, err = llm.New(cfg)
	if err != nil {
		return nil, false, err
	}
	return client, false, nil
}
