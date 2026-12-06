package sandbox

// Kubernetes backend: one disposable Job per execution via kubectl. The
// parity contract is the same as docker — ephemeral pod, non-root, sealed
// env, no direct egress outside the task's network policy.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// Kube runs specs as kubectl Jobs in a dedicated namespace.
type Kube struct {
	Bin       string // default "kubectl"
	Namespace string // default "zerqon-sandbox"
	Context   string // optional kube context
	Image     string // default worker image
}

func (k *Kube) Name() string { return "kube" }

func (k *Kube) bin() string {
	if k.Bin != "" {
		return k.Bin
	}
	return "kubectl"
}

func (k *Kube) ns() string {
	if k.Namespace != "" {
		return k.Namespace
	}
	return "zerqon-sandbox"
}

// Ping verifies cluster access and the namespace.
func (k *Kube) Ping(ctx context.Context) error {
	args := []string{}
	if k.Context != "" {
		args = append(args, "--context", k.Context)
	}
	args = append(args, "get", "namespace", k.ns())
	out, err := exec.CommandContext(ctx, k.bin(), args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("sandbox: kube: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Exec creates a Job, waits for completion and returns its logs.
func (k *Kube) Exec(ctx context.Context, spec *Spec) (*Result, error) {
	if err := Validate(spec); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, spec.Timeout)
	defer cancel()

	image := spec.Image
	if image == "" {
		image = k.Image
	}
	if image == "" {
		return nil, fmt.Errorf("sandbox: no image for exec")
	}

	pod := map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   map[string]any{"generateName": "zerqon-task-", "labels": map[string]any{"app": "zerqon-worker", "task": spec.TaskID}},
		"spec": map[string]any{
			"restartPolicy":                "Never",
			"automountServiceAccountToken": false,
			"enableServiceLinks":           false,
			"hostNetwork":                  false,
			"hostPID":                      false,
			"hostIPC":                      false,
			"securityContext":              map[string]any{"runAsNonRoot": true, "runAsUser": 65534},
			"containers": []any{map[string]any{
				"name":            "worker",
				"image":           image,
				"command":         spec.Argv,
				"workingDir":      orDefault(spec.WorkDir, "/task"),
				"env":             envList(spec.Env),
				"securityContext": map[string]any{"allowPrivilegeEscalation": false, "privileged": false, "readOnlyRootFilesystem": true},
				"resources": map[string]any{
					"limits": map[string]any{"memory": "512Mi", "cpu": "1"},
				},
			}},
		},
	}
	manifest, err := json.Marshal(pod)
	if err != nil {
		return nil, err
	}

	base := k.kubeArgs()
	// Create the pod from the manifest on stdin.
	create := exec.CommandContext(ctx, k.bin(), append(append([]string{}, base...), "create", "-f", "-")...)
	create.Stdin = bytes.NewReader(manifest)
	if out, err := create.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("sandbox: kube create: %v: %s", err, strings.TrimSpace(string(out)))
	}

	deadline := time.Now().Add(spec.Timeout)
	name := ""
	for name == "" {
		if time.Now().After(deadline) || ctx.Err() != nil {
			return &Result{ExitCode: -1, Stderr: []byte("sandbox: kube pod never started")}, nil
		}
		time.Sleep(300 * time.Millisecond)
		get := exec.CommandContext(ctx, k.bin(), append(append([]string{}, base...),
			"get", "pods", "-l", "task="+spec.TaskID, "--field-selector", "status.phase!=Succeeded,status.phase!=Failed",
			"-o", "json")...)
		_ = get
		// Simpler: ask for the newest pod by label and wait until it reports a phase.
		name = k.findPod(ctx, spec.TaskID)
	}

	wait := exec.CommandContext(ctx, k.bin(), append(append([]string{}, base...),
		"wait", "--for=jsonpath={.status.phase}!={}", "pod/"+name, "--timeout", spec.Timeout.String())...)
	_ = wait.Run()

	start := time.Now()
	logs := exec.CommandContext(ctx, k.bin(), append(append([]string{}, base...), "logs", "pod/"+name)...)
	var stdout, stderr bytes.Buffer
	logs.Stdout = &stdout
	logs.Stderr = &stderr
	err = logs.Run()
	res := &Result{Stdout: stdout.Bytes(), Stderr: stderr.Bytes(), Duration: time.Since(start)}
	if err != nil {
		res.ExitCode = -1
	} else {
		res.ExitCode = k.exitCode(ctx, base, name)
	}
	// The pod is disposable: best-effort cleanup, never blocks the result.
	del := exec.CommandContext(context.WithoutCancel(ctx), k.bin(), append(append([]string{}, base...), "delete", "pod", name, "--ignore-not-found", "--wait=false")...)
	_ = del.Run()
	return res, nil
}

func (k *Kube) kubeArgs() []string {
	args := []string{}
	if k.Context != "" {
		args = append(args, "--context", k.Context)
	}
	return append(args, "-n", k.ns())
}

func (k *Kube) findPod(ctx context.Context, taskID string) string {
	out, err := exec.CommandContext(ctx, k.bin(), append(append([]string{}, k.kubeArgs()...),
		"get", "pods", "-l", "task="+taskID, "-o", "jsonpath={.items[0].metadata.name}")...).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func (k *Kube) exitCode(ctx context.Context, base []string, pod string) int {
	out, err := exec.CommandContext(ctx, k.bin(), append(append([]string{}, base...),
		"get", "pod/"+pod, "-o", "jsonpath={.status.containerStatuses[0].state.terminated.exitCode}")...).Output()
	if err != nil {
		return -1
	}
	code := 0
	if _, err := fmt.Sscanf(strings.TrimSpace(string(out)), "%d", &code); err != nil {
		return -1
	}
	return code
}

func envList(env map[string]string) []any {
	out := []any{}
	for k, v := range env {
		out = append(out, map[string]any{"name": k, "value": v})
	}
	return out
}

func orDefault(v, def string) string {
	if v == "" {
		return def
	}
	return v
}
