package llmpool

// Building a pool from the console's stored profile registry (Phase 4.4):
// the failover chain is the operator's model choice - the ACTIVE profile
// first, the rest as failover - and every consumer of the llm.ChatClient
// contract (chat, planner, exploiter workers, the CLI engine) rides the
// SAME chain. Failover happens per request inside the pool: a transport
// error on one profile tries the next; the caller's own strike counter
// (the planner's 3-strikes) stays the honest last resort ACROSS the pool.

import (
	"context"
	"log"

	"github.com/IloveSinigang666/zerqon/internal/storage"
)

// ProfileStore is the slice of the console's profile registry the pool
// needs (storage.LLMProfileStore satisfies it).
type ProfileStore interface {
	List(ctx context.Context) ([]storage.LLMProfile, error)
	APIKey(ctx context.Context, id string) (string, error)
}

// FromProfileStore builds a Pool from the registry's profiles. A profile
// whose key cannot be unsealed is skipped with a log line - one broken
// profile must not take down the chain the operator built. ErrNoProvider
// when nothing usable remains: the caller falls back to its own config.
func FromProfileStore(ctx context.Context, st ProfileStore) (*Pool, error) {
	if st == nil {
		return nil, ErrNoProvider
	}
	profiles, err := st.List(ctx)
	if err != nil {
		return nil, err
	}
	chain := make([]Profile, 0, len(profiles))
	for _, p := range profiles {
		lp := Profile{
			ID: p.ID, Name: p.Name, Format: Format(p.Format),
			BaseURL: p.BaseURL, Model: p.Model, Priority: p.Priority,
			Active: p.Active, RateRPM: p.RateRPM, MaxTokens: p.MaxTokens,
		}
		if p.Format != storage.LLMFormatOllama {
			key, kerr := st.APIKey(ctx, p.ID)
			if kerr != nil {
				log.Printf("llmpool: skipping %q - %v", p.Name, kerr)
				continue
			}
			lp.APIKey = key
		}
		chain = append(chain, lp)
	}
	if len(chain) == 0 {
		return nil, ErrNoProvider
	}
	return New(chain), nil
}
