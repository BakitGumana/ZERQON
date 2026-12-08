package core

import "time"

// Company is the shared-asset grouping (P1): one operator account scopes
// its work under companies; assets and tasks reference one.
type Company struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
}
