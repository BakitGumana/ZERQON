package tools

// Regression for the make_tool dispatch bug (0caa003): make_tool runs via
// Run() and is NOT a CommandBuilder, but it had been registered with
// inProcess=false. The exploiter dispatch routes `entry.InProcess` tools
// through the in-process runner and everything else through the
// command-shaped sandbox path, which asserts CommandBuilder - so a
// not-in-process, not-CommandBuilder tool fell through to command parsing,
// produced an empty command, and was rejected with "has no command shape".
// The pre-existing make_tool tests call Run() directly and so never exercised
// registration, which is where the bug lived.

import "testing"

func TestMakeToolRegisteredInProcess(t *testing.T) {
	reg, err := Offensive()
	if err != nil {
		t.Fatalf("Offensive(): %v", err)
	}
	entry, ok := reg.Get("make_tool")
	if !ok {
		t.Fatal("make_tool is not registered in the offensive registry")
	}

	// The invariant the dispatch depends on: make_tool must be in-process,
	// because it is not a CommandBuilder and so cannot take the sandbox path.
	if _, isCmd := entry.Tool.(CommandBuilder); isCmd {
		t.Fatal("make_tool unexpectedly implements CommandBuilder; update this guard")
	}
	if !entry.InProcess {
		t.Fatal("make_tool must be registered InProcess: it has no command shape, " +
			"so the command-shaped path rejects it with \"has no command shape\"")
	}
}
