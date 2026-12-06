package cli

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"github.com/IloveSinigang666/zerqon/internal/sandbox"
)

var sandboxCmd = &cobra.Command{
	Use:   "sandbox",
	Short: "Sandbox posture commands",
}

var sandboxSelfTestCmd = &cobra.Command{
	Use:   "selftest",
	Short: "Prove the isolation boundary holds before running tasks",
	RunE: func(cmd *cobra.Command, args []string) error {
		backendName, _ := cmd.Flags().GetString("backend")
		image, _ := cmd.Flags().GetString("image")
		kubeNS, _ := cmd.Flags().GetString("namespace")
		kubeCtx, _ := cmd.Flags().GetString("context")

		var backend sandbox.Backend
		switch strings.ToLower(backendName) {
		case "docker":
			backend = &sandbox.Docker{DefaultImage: image}
		case "kube":
			backend = &sandbox.Kube{Image: image, Namespace: kubeNS, Context: kubeCtx}
		default:
			return fmt.Errorf("unknown backend %q (want docker or kube)", backendName)
		}
		st := &sandbox.SelfTest{Backend: backend, Image: image}
		checks, err := st.Run(context.Background(), "ZERQON_HOST_CANARY", os.Getenv("ZERQON_HOST_CANARY"))
		if err != nil {
			return err
		}
		for _, c := range checks {
			mark := "FAIL"
			if c.OK {
				mark = "ok"
			}
			fmt.Printf("  %-5s %-18s %s\n", mark, c.Name, c.Detail)
		}
		if ok, why := sandbox.Passed(checks); !ok {
			fmt.Fprintln(os.Stderr, why)
			os.Exit(1)
		}
		fmt.Println("isolation boundary verified")
		return nil
	},
}

func init() {
	sandboxSelfTestCmd.Flags().String("backend", "docker", "docker | kube")
	sandboxSelfTestCmd.Flags().String("image", "zerqon-worker:dev", "worker image")
	sandboxSelfTestCmd.Flags().String("namespace", "zerqon-sandbox", "kubernetes namespace (kube backend)")
	sandboxSelfTestCmd.Flags().String("context", "", "kubernetes context (kube backend)")
	sandboxCmd.AddCommand(sandboxSelfTestCmd)
	rootCmd.AddCommand(sandboxCmd)
}
