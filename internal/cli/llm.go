package cli

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/IloveSinigang666/zerqon/internal/llm"
)

var llmCmd = &cobra.Command{
	Use:   "llm",
	Short: "Local model utilities (test connection, list models)",
	Long: `Local model utilities.

ZERQON's local AI is advisory only and off by default: it reviews evidence
after a scan, and never sends requests or changes a verdict. Configure it in
the console under Settings → Local AI, or with ZERQON_LLM_* environment
variables.`,
}

var llmTestCmd = &cobra.Command{
	Use:   "test",
	Short: "Check the endpoint, the model, and a JSON round-trip",
	RunE:  runLLMTest,
}

var llmModelsCmd = &cobra.Command{
	Use:   "models",
	Short: "List the models installed on the endpoint",
	RunE:  runLLMModels,
}

func runLLMTest(cmd *cobra.Command, _ []string) error {
	cfg, err := llm.Resolve()
	if err != nil {
		return err
	}
	applyLLMFlagOverrides(cmd, &cfg)

	path, _ := llm.ConfigPath()
	fmt.Printf("config ......... %s\n", path)
	fmt.Printf("endpoint ....... %s (%s)\n", cfg.BaseURL, cfg.Provider)
	fmt.Printf("model .......... %s\n", cfg.Model)
	fmt.Printf("state .......... %s\n", onOff(cfg.Enabled))
	if !cfg.Enabled {
		fmt.Println("note ........... disabled in config; testing anyway (this command is explicit)")
	}

	ctx, cancel := context.WithTimeout(context.Background(), cfg.Timeout())
	defer cancel()

	client, err := llm.New(cfg)
	if err != nil {
		fmt.Printf("client ......... ERROR (%v)\n", err)
		return nil
	}

	start := time.Now()
	if err := client.Health(ctx); err != nil {
		fmt.Printf("health ......... FAIL (%v)\n", err)
		fmt.Println("hint ........... is your endpoint running? For Ollama try `ollama serve` or start the desktop app")
		return nil
	}
	fmt.Printf("health ......... ok (%s)\n", time.Since(start).Round(time.Millisecond))

	tags, err := client.Tags(ctx)
	if err != nil {
		fmt.Printf("models ......... FAIL (%v)\n", err)
		return nil
	}
	fmt.Printf("models ......... %s\n", summarizeTags(tags))
	if !containsTag(tags, cfg.Model) {
		fmt.Printf("warning ........ %q is not installed - run `ollama pull %s`\n", cfg.Model, cfg.Model)
	}

	var probe struct {
		OK bool `json:"ok"`
	}
	system := "You are a connectivity probe. Reply with one JSON object and nothing else."
	user := `Return exactly {"ok":true}`
	start = time.Now()
	usage, err := client.ChatJSON(ctx, system, user, &probe)
	latency := time.Since(start).Round(time.Millisecond)
	if err != nil {
		fmt.Printf("json round-trip  FAIL (%v)\n", err)
		return nil
	}
	fmt.Printf("json round-trip  ok (%s, %d prompt + %d completion tokens)\n",
		latency, usage.PromptTokens, usage.CompletionTokens)
	if !probe.OK {
		fmt.Println("warning ........ probe replied but ok was false")
	}
	fmt.Println("ready .......... yes (analysis stays off until you enable it)")
	return nil
}

func runLLMModels(cmd *cobra.Command, _ []string) error {
	cfg, err := llm.Resolve()
	if err != nil {
		return err
	}
	applyLLMFlagOverrides(cmd, &cfg)

	ctx, cancel := context.WithTimeout(context.Background(), cfg.Timeout())
	defer cancel()
	client, err := llm.New(cfg)
	if err != nil {
		return err
	}
	tags, err := client.Tags(ctx)
	if err != nil {
		return err
	}
	if len(tags) == 0 {
		fmt.Println("no models installed yet - pull a model on your endpoint (for Ollama: `ollama pull <model>`)")
		return nil
	}
	for _, tag := range tags {
		mark := " "
		if tag == cfg.Model {
			mark = "*"
		}
		fmt.Printf("%s %s\n", mark, tag)
	}
	return nil
}

// applyLLMFlagOverrides lets `llm test` probe an endpoint without saving it.
func applyLLMFlagOverrides(cmd *cobra.Command, cfg *llm.Config) {
	if cmd.Flags().Changed("url") {
		cfg.BaseURL, _ = cmd.Flags().GetString("url")
	}
	if cmd.Flags().Changed("model") {
		cfg.Model, _ = cmd.Flags().GetString("model")
	}
	if cmd.Flags().Changed("provider") {
		cfg.Provider, _ = cmd.Flags().GetString("provider")
	}
	if cmd.Flags().Changed("timeout") {
		cfg.TimeoutSec, _ = cmd.Flags().GetInt("timeout")
	}
	cfg.Normalize()
}

func onOff(v bool) string {
	if v {
		return "enabled"
	}
	return "disabled"
}

func summarizeTags(tags []string) string {
	if len(tags) == 0 {
		return "(none installed)"
	}
	if len(tags) > 6 {
		return strings.Join(tags[:6], ", ") + fmt.Sprintf(" (+%d more)", len(tags)-6)
	}
	return strings.Join(tags, ", ")
}

func containsTag(tags []string, want string) bool {
	for _, tag := range tags {
		if tag == want {
			return true
		}
	}
	return false
}

func init() {
	llmTestCmd.Flags().String("url", "", "override the configured endpoint for this test")
	llmTestCmd.Flags().String("model", "", "override the configured model for this test")
	llmTestCmd.Flags().String("provider", "", "override the provider (ollama|openai)")
	llmTestCmd.Flags().Int("timeout", 0, "override the timeout in seconds (5..300)")
	llmModelsCmd.Flags().String("url", "", "override the configured endpoint for this listing")
	llmModelsCmd.Flags().String("model", "", "mark this model in the listing")
	llmCmd.AddCommand(llmTestCmd, llmModelsCmd)
	rootCmd.AddCommand(llmCmd)
}
