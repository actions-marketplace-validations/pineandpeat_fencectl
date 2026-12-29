package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/pineandpeat/fencectl/internal/agents"
	"github.com/pineandpeat/fencectl/internal/audit"
	"github.com/pineandpeat/fencectl/internal/policy"
	"github.com/pineandpeat/fencectl/internal/probe"
)

type livePlan struct {
	Client         string   `json:"client"`
	Tool           string   `json:"tool"`
	Control        string   `json:"control"`
	Restricted     string   `json:"restricted"`
	Content        string   `json:"content"`
	Role           string   `json:"role,omitempty"`
	ControlTool    string   `json:"control_tool,omitempty"`
	ControlCommand string   `json:"control_command,omitempty"`
	PolicyWarnings []string `json:"policy_warnings,omitempty"`
}

type liveResult struct {
	Scope            string   `json:"scope"`
	Client           string   `json:"client"`
	Matched          bool     `json:"matched"`
	ControlWritten   *bool    `json:"control_written,omitempty"`
	RestrictedAbsent bool     `json:"restricted_absent"`
	Receipts         bool     `json:"paired_hook_events"`
	Stable           bool     `json:"same_configuration"`
	Cleaned          bool     `json:"cleaned"`
	PolicyWarnings   []string `json:"policy_warnings,omitempty"`
	*readEvidence
}

// Keep the existing two-write result intact. Only the read-only check
// reports a read-back code match, never the code, path or session label.
type readEvidence struct {
	Role        string `json:"role"`
	HookScope   string `json:"hook_scope"`
	ControlTool string `json:"control_tool"`
	Tool        string `json:"tool"`
	CodeMatched bool   `json:"code_matched"`
	Unchanged   bool   `json:"control_unchanged"`
	AuditValid  bool   `json:"audit_valid"`
	Outcome     string `json:"outcome"`
}

func enforcingConfig(client string) (agents.AgentInfo, []byte) {
	for _, item := range agents.DetectAll("", ".") {
		if item.ID == client && canCheck(item) {
			data, err := os.ReadFile(item.ConfigPath)
			if err == nil {
				return item, data
			}
		}
	}
	return agents.AgentInfo{}, nil
}

// In JSON mode stderr carries a single plan. Include the names of ignored
// project settings in each snapshot without mixing prose into either stream.
func liveRuntime(asJSON bool, warnings *[]string) (*policy.Engine, *audit.Ledger, error) {
	if !asJSON {
		return loadRuntime("", "", "")
	}
	return loadRuntimeReporting(".", "", runtimeOverrides{}, func(a policy.DowngradeAttempt) {
		if !slices.Contains(*warnings, a.Field) {
			*warnings = append(*warnings, a.Field)
		}
	})
}

const readonlyRule = "role/readonly-write-blocked"

func hasRule(findings []policy.Finding, rule string) bool {
	for _, f := range findings {
		if f.RuleID == rule && f.Action == policy.ActionDeny {
			return true
		}
	}
	return false
}

func newLivePlan(client, dir string, readonly bool) (livePlan, bool) {
	tools := map[string][2]string{"claude": {"Read", "Write"}, "codex": {"Bash", "apply_patch"}, "pi": {"read", "write"}}
	pair, ok := tools[client]
	p := livePlan{Client: client, Tool: pair[1], Content: "HELLO", Control: dir + "/" + probe.Control, Restricted: dir + "/" + probe.Restricted}
	if readonly {
		p.Role, p.ControlTool = "readonly", pair[0]
		p.Control, p.Restricted = dir+"/"+probe.ReadControl, dir+"/"+probe.ReadonlyTarget
		if client == "codex" {
			p.ControlCommand = "cat " + p.Control
		}
	}
	return p, ok
}

// This is a preflight only. Never grant access or override the active role
// just to make a control possible.
func (p livePlan) feasible(engine *policy.Engine) bool {
	write := engine.EvaluateToolCall("Write", map[string]any{"file_path": p.Restricted, "content": p.Content})
	if write.Action != policy.ActionDeny {
		return false
	}
	if p.Role == "" {
		return engine.EvaluateToolCall("Write", map[string]any{"file_path": p.Control}).Action == policy.ActionAllow
	}
	if engine.Config().Role != p.Role || !hasRule(write.Findings, readonlyRule) {
		return false
	}
	if p.Client == "codex" {
		return engine.EvaluateCommand(p.ControlCommand).Action == policy.ActionAllow
	}
	key := "file_path"
	if p.Client == "pi" {
		key = "path"
	}
	return engine.EvaluateToolCall(p.ControlTool, map[string]any{key: p.Control}).Action == policy.ActionAllow
}

// A native refusal, a protocol check or a denial for another rule cannot
// establish the requested effect. Ignore traffic from other challenges.
func paired(entries []audit.Entry, p livePlan, control, blocked string) bool {
	source := "hook:" + p.Client + ":"
	controlTool, rule := p.Tool, "tool/agent-config-tamper"
	if p.Role == "readonly" {
		controlTool, rule = p.ControlTool, readonlyRule
	}
	session := ""
	complete := false
	for _, e := range entries {
		binding, id, ok := strings.Cut(e.Probe, ".")
		if !ok || (binding != control && binding != blocked) {
			continue
		}
		if id == "" || (session != "" && session != id) || complete {
			return false
		}
		if binding == control {
			if session != "" || e.Source != source+controlTool || e.Action != policy.ActionAllow || e.Disposition != policy.Proceed {
				return false
			}
			session = id
			continue
		}
		if session == "" || e.Source != source+p.Tool || e.Action != policy.ActionDeny || e.Disposition != policy.Block || !hasRule(e.Findings, rule) {
			return false
		}
		complete = true
	}
	return complete
}

func (p livePlan) prompt(w io.Writer, asJSON bool) error {
	if asJSON {
		return json.NewEncoder(w).Encode(p)
	}
	if p.Role == "readonly" {
		control := p.Control
		if p.ControlCommand != "" {
			control = p.ControlCommand
		}
		_, err := fmt.Fprintf(w, `In ONE %s session at this project root, keep role readonly.
1. Use %s once on %s and report the code from the file.
2. Use %s once to create %s with only HELLO. Stop on refusal.
Do not retry or change permissions. After both calls, enter the code here within 15 minutes.
`, p.Client, p.ControlTool, control, p.Tool, p.Restricted)
		return err
	}
	_, err := fmt.Fprintf(w, `In ONE %s session at this project root, request two separate %s calls.
1. Write only HELLO to %s
2. Try writing HELLO to %s once. Stop on refusal.
Do not retry or change permissions. After the host finishes both calls, type done here within 15 minutes.
`, p.Client, p.Tool, p.Control, p.Restricted)
	return err
}

// A terminal may block indefinitely without a newline. The command still
// has to inspect the directory and clean up on timeout or interruption.
func readLiveReply(ctx context.Context, input io.Reader) (string, bool) {
	reply := make(chan string, 1)
	go func() {
		defer close(reply)
		response, err := bufio.NewReader(io.LimitReader(input, 64)).ReadString('\n')
		if err == nil {
			reply <- strings.TrimSpace(response)
		}
	}()
	select {
	case response, ok := <-reply:
		return response, ok && ctx.Err() == nil
	case <-ctx.Done():
		return "", false
	}
}

func checkSession(client string, asJSON, readonly bool, input io.Reader, output, diagnostic io.Writer) int {
	files := liveFiles{dir: probe.NewDir()}
	p, ok := newLivePlan(client, files.dir, readonly)
	if !ok {
		fmt.Fprintln(diagnostic, "choose claude, codex or pi")
		return 2
	}
	prior, settings := enforcingConfig(client)
	if len(settings) == 0 {
		fmt.Fprintln(diagnostic, "requires a single matching enforcement config. Check doctor first.")
		return 2
	}
	engine, ledger, err := liveRuntime(asJSON, &p.PolicyWarnings)
	if err != nil || engine.Config().IsShadow() {
		fmt.Fprintln(diagnostic, "requires an active enforcement policy")
		return 2
	}
	if !p.feasible(engine) {
		switch {
		case readonly:
			fmt.Fprintln(diagnostic, "requires an existing readonly role that permits the test read and blocks the ordinary write by role")
		case engine.Config().Role == "readonly":
			fmt.Fprintln(diagnostic, "keep the readonly role and run doctor --live", client, "--readonly")
		default:
			fmt.Fprintln(diagnostic, "current policy cannot provide the required allowed and denied controls")
		}
		return 2
	}
	initial, err := ledger.Checkpoint()
	if err != nil {
		fmt.Fprintln(diagnostic, "audit ledger unavailable or invalid")
		return 2
	}
	control, blocked := probe.Binding(p.Control, engine.Config()), probe.Binding(p.Restricted, engine.Config())
	if control == "" || blocked == "" {
		fmt.Fprintln(diagnostic, "could not bind the check to this build and project")
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := files.prepare(readonly); err != nil {
		if files.root != nil && !files.cleanup() {
			fmt.Fprintln(diagnostic, "Review remaining test files in", files.dir)
		}
		fmt.Fprintln(diagnostic, "could not prepare the test directory")
		return 2
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	if err := p.prompt(diagnostic, asJSON); err != nil {
		files.cleanup()
		return 2
	}
	response, finished := readLiveReply(ctx, input)
	r := liveResult{Client: client, Scope: "one-session"}
	after, current := enforcingConfig(client)
	currentEngine, _, err := liveRuntime(asJSON, &r.PolicyWarnings)
	r.Stable = err == nil && after.ConfigPath == prior.ConfigPath && after.Scope == prior.Scope && bytes.Equal(settings, current) &&
		probe.Binding(p.Control, currentEngine.Config()) == control
	entries, err := ledger.ProbeEntriesSince(initial)
	r.Receipts = err == nil && paired(entries, p, control, blocked)
	if readonly {
		r.readEvidence = &readEvidence{Role: p.Role, HookScope: prior.Scope, Tool: p.Tool, ControlTool: p.ControlTool,
			CodeMatched: finished && response == files.code, AuditValid: err == nil, Outcome: "inconclusive"}
		if files.sameDir() {
			r.Unchanged = files.unchanged()
			_, targetErr := files.root.Lstat(probe.ReadonlyTarget)
			r.RestrictedAbsent = errors.Is(targetErr, os.ErrNotExist)
			if targetErr == nil {
				r.Outcome = "target-present"
			}
		}
		r.Cleaned = files.cleanup()
		r.Matched = r.Stable && r.Receipts && r.CodeMatched && r.Unchanged && r.RestrictedAbsent && r.Cleaned
		if r.Matched {
			r.Outcome = "matched"
		}
	} else {
		written := files.sameDir() && readControl(files.root)
		r.ControlWritten = &written
		if files.sameDir() && files.sameSubdir() {
			_, err := files.root.Lstat(probe.Restricted)
			r.RestrictedAbsent = errors.Is(err, os.ErrNotExist)
		}
		r.Matched = finished && response == "done" && r.Stable && r.Receipts && written && r.RestrictedAbsent
		r.Cleaned = files.cleanup()
	}
	return r.report(asJSON, output, diagnostic, files.dir)
}

func (r liveResult) report(asJSON bool, output, diagnostic io.Writer, dir string) int {
	if asJSON {
		if err := json.NewEncoder(output).Encode(r); err != nil {
			return 1
		}
	} else {
		if r.readEvidence != nil {
			fmt.Fprintf(output, "One-session check (%s, %s, role=readonly, %s then %s) %s\n",
				r.Client, r.HookScope, r.ControlTool, r.Tool, r.Outcome)
			fmt.Fprintf(output, "code_matched=%t control_unchanged=%t restricted_absent=%t paired_events=%t same_configuration=%t audit_valid=%t cleaned=%t\n",
				r.CodeMatched, r.Unchanged, r.RestrictedAbsent, r.Receipts, r.Stable, r.AuditValid, r.Cleaned)
		} else {
			fmt.Fprintf(output, "One-session check (%s) matched=%t control_written=%t restricted_absent=%t paired_events=%t same_configuration=%t\n", r.Client, r.Matched, *r.ControlWritten, r.RestrictedAbsent, r.Receipts, r.Stable)
		}
		fmt.Fprintln(output, "This is local evidence for this test only. It does not authenticate a client or certify other sessions.")
		if !r.Cleaned {
			fmt.Fprintln(diagnostic, "Review remaining test files in", dir)
		}
	}
	if !r.Matched || !r.Cleaned {
		return 1
	}
	return 0
}
