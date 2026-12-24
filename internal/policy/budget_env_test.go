package policy

// BudgetGateFromEnv (governance 3.3): the env-configured task budget. No
// config = unlimited (the caller warns); malformed config = an error, also
// reported as unlimited, never a silently ignored limit.

import (
	"errors"
	"strings"
	"testing"
)

func TestBudgetGateFromEnvUnlimitedWithoutConfig(t *testing.T) {
	t.Setenv("ZERQON_TASK_BUDGET", "")
	t.Setenv("ZERQON_TASK_TURNS", "")
	g, unlimited, err := BudgetGateFromEnv("task-env-1")
	if err != nil {
		t.Fatal(err)
	}
	if !unlimited || g != nil {
		t.Fatalf("no config: want unlimited/nil gate, got unlimited=%v gate=%v", unlimited, g)
	}
}

func TestBudgetGateFromEnvConfiguresGate(t *testing.T) {
	t.Setenv("ZERQON_TASK_BUDGET", "100000")
	t.Setenv("ZERQON_TASK_TURNS", "7")
	t.Setenv("ZERQON_TASK_WRAPUP", "4000")
	g, unlimited, err := BudgetGateFromEnv("task-env-2")
	if err != nil || unlimited {
		t.Fatalf("configured: err=%v unlimited=%v", err, unlimited)
	}
	if g == nil {
		t.Fatal("nil gate")
	}
	if got := g.Remaining("task-env-2"); got != 100000-4000 {
		t.Fatalf("remaining = %d, want %d (budget minus reserve)", got, 100000-4000)
	}
	// Turn budget enforced.
	if err := g.Allow("task-env-2", SpendWorker, 1); err != nil {
		t.Fatal(err)
	}
	g.Charge("task-env-2", 0, 7)
	if err := g.Allow("task-env-2", SpendWorker, 1); !errors.Is(err, ErrBudgetExhausted) {
		t.Fatalf("turn budget not enforced: %v", err)
	}
}

func TestBudgetGateFromEnvDefaultsReserve(t *testing.T) {
	t.Setenv("ZERQON_TASK_BUDGET", "40000")
	t.Setenv("ZERQON_TASK_TURNS", "")
	t.Setenv("ZERQON_TASK_WRAPUP", "")
	g, unlimited, err := BudgetGateFromEnv("task-env-3")
	if err != nil || unlimited {
		t.Fatalf("err=%v unlimited=%v", err, unlimited)
	}
	// 2.5% of 40000 = 1000.
	if got := g.Remaining("task-env-3"); got != 39000 {
		t.Fatalf("remaining = %d, want 39000 (2.5%% default reserve)", got)
	}
}

func TestBudgetGateFromEnvRejectsMalformed(t *testing.T) {
	t.Setenv("ZERQON_TASK_BUDGET", "lots")
	t.Setenv("ZERQON_TASK_TURNS", "")
	_, unlimited, err := BudgetGateFromEnv("task-env-4")
	if err == nil || !strings.Contains(err.Error(), "ZERQON_TASK_BUDGET") {
		t.Fatalf("malformed budget must error loudly, got err=%v", err)
	}
	if !unlimited {
		t.Fatal("a malformed limit must degrade to reported-unlimited, never a silent cap")
	}

	t.Setenv("ZERQON_TASK_BUDGET", "")
	t.Setenv("ZERQON_TASK_TURNS", "-3")
	_, unlimited, err = BudgetGateFromEnv("task-env-4")
	if err == nil || !strings.Contains(err.Error(), "ZERQON_TASK_TURNS") {
		t.Fatalf("negative turns must error loudly, got err=%v", err)
	}
	if !unlimited {
		t.Fatal("malformed config must read as unlimited")
	}
}
