package probe

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pineandpeat/fencectl/internal/policy"
)

// The host may report an absolute path through the OS alias of the same
// project. It must never be enough for two different roots to share the
// same suffix.
func TestPhysicalProjectRoot(t *testing.T) {
	base := t.TempDir()
	project := filepath.Join(base, "project")
	alias := filepath.Join(base, "project-alias")
	if err := os.Mkdir(project, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(project, alias); err != nil {
		t.Skip("OS does not permit a directory symlink")
	}
	t.Chdir(project)
	cfg := policy.DefaultConfig()
	name := NewDir()
	for _, leaf := range []string{Control, Restricted} {
		path := filepath.Join(name, leaf)
		expected := Receipt(path, "single-session", cfg)
		if expected == "" {
			t.Fatal("expected relative receipt")
		}
		if got := Receipt(filepath.Join(base, path), "single-session", cfg); got != "" {
			t.Fatal("accepted a different project")
		}
		if got := Receipt(filepath.Join(alias, path), "single-session", cfg); got != expected {
			t.Errorf("did not match the same project through its alias for %s", leaf)
		}
	}
}
func TestChallengesAreBoundToSessionPathAndPolicy(t *testing.T) {
	base := t.TempDir()
	t.Chdir(base)
	cfg := policy.DefaultConfig()
	dir := NewDir()
	path := filepath.Join(dir, Control)
	expected := Receipt(path, "session-one", cfg)
	if expected == "" || strings.Contains(expected, "session-one") {
		t.Fatal("receipt must be opaque")
	}
	for _, alt := range []string{"normal.txt", filepath.Join(prefix+"old", Control), filepath.Join(prefix+strings.Repeat("z", 32), Control), filepath.Join("nonexistent", dir, Control), filepath.Join(dir, "different.txt")} {
		if Receipt(alt, "session-one", cfg) != "" {
			t.Errorf("accepted %s", alt)
		}
	}
	for _, other := range []string{Receipt(path, "session-two", cfg), Receipt(filepath.Join(dir, Restricted), "session-one", cfg), Receipt(filepath.Join(NewDir(), Control), "session-one", cfg)} {
		if other == "" || expected == other {
			t.Error("receipt reused")
		}
	}
	if Receipt(path, "", cfg) != "" || Receipt(path, "session-one", nil) != "" {
		t.Error("missing identity accepted")
	}
	cfg.Role = "readonly"
	if other := Receipt(path, "session-one", cfg); other == expected || other == "" {
		t.Error("policy change not reflected")
	}
	cfg.Mode = "shadow"
	if Receipt(path, "session-one", cfg) != "" {
		t.Error("observation treated as enforcement")
	}
}

func TestPatchWrapperRequiresTheCompleteGeneratedRequest(t *testing.T) {
	dir := NewDir()
	request := func(path string) string {
		return "apply_patch <<'PATCH'\n*** Begin Patch\n*** Add File: " + path + "\n+HELLO\n*** End Patch\nPATCH"
	}
	for _, leaf := range []string{ReadonlyTarget, Control, Restricted} {
		cmd := request(dir + "/" + leaf)
		if !IsPatchWrapper(cmd) || !IsPatchWrapper(strings.ReplaceAll(cmd+"\n", "\n", "\r\n")) {
			t.Fatal("expected complete test wrapper")
		}
	}
	cmd := request(dir + "/" + ReadonlyTarget)
	for _, other := range []string{"git status", cmd + "\ngit status", request("project/write.txt"),
		request(dir + "/other.txt"), strings.Replace(cmd, "+HELLO", "+other", 1)} {
		if IsPatchWrapper(other) {
			t.Fatal("ordinary command mistaken for a test wrapper")
		}
	}
}

func TestReadonlyPathsHaveNarrowBindings(t *testing.T) {
	t.Chdir(t.TempDir())
	dir := NewDir()
	read := dir + "/" + ReadControl
	target := dir + "/" + ReadonlyTarget
	cfg := policy.DefaultConfig()
	if Binding(read, cfg) != "" || Binding(target, cfg) != "" {
		t.Fatal("read-only path bound under the default role")
	}
	cfg.Role = "readonly"
	first, second := Receipt(read, "session", cfg), Receipt(target, "session", cfg)
	if first == "" || second == "" || first == second || strings.Split(first, ".")[1] != strings.Split(second, ".")[1] {
		t.Fatal("incorrect session binding")
	}
	for _, tc := range []struct{ client, tool, key, value, command, want string }{
		{"claude", "Read", "file_path", read, "", read},
		{"pi", "read", "path", read, "", read},
		{"codex", "Bash", "", "", "cat " + read, read},
		{"codex", "Bash", "", "", "cat " + read + " other.txt", ""},
		{"codex", "Bash", "", "", "cat ./" + read, ""},
		{"codex", "Bash", "", "", "cat " + dir + "/x/../read.txt", ""},
		{"codex", "Bash", "", "", "cat " + dir + "/write.txt", ""},
		{"codex", "exec_command", "", "", "cat " + read, ""},
		{"claude", "Read", "file_path", target, "", ""},
		{"pi", "read", "file_path", read, "", ""},
		{"pi", "write", "path", read, "", ""},
	} {
		if got := ReadPath(tc.client, tc.tool, map[string]any{tc.key: tc.value}, tc.command); got != tc.want {
			t.Errorf("%s %s got %q, want %q", tc.client, tc.tool, got, tc.want)
		}
	}
}
