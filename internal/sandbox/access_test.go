package sandbox

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"riskcontrol/internal/model"
)

func TestDefaultSandboxAccess(t *testing.T) {
	home := filepath.Join(string(filepath.Separator), "Users", "alice")
	project := filepath.Join(home, "code", "app")
	std := model.SandboxProfileSpec{Preset: PresetStandard}
	withProject := model.SandboxProfileSpec{Preset: PresetStandard, WorkDir: project}
	wholeHome := model.SandboxProfileSpec{Preset: PresetStandard, WorkDir: home}

	cases := []struct {
		spec model.SandboxProfileSpec
		op   string
		path string
		want bool
	}{
		// Package runners work without a workspace.
		{std, OpFileWrite, "~/.npm/_npx/abc/package.json", true},
		{std, OpFileWrite, "~/.cache/uv/wheels-v6/x", true},
		{std, OpFileWrite, "~/.cache/npm/_cacache/tmp/x", true},
		{std, OpFileWrite, "~/.local/share/uv/tools/.lock", true},
		{std, OpFileWrite, "~/.local/share/uv/tools/.tmpAb12/x", true},
		{std, OpFileWrite, "~/.local/share/uv/tools", true},
		{std, OpFileWrite, "~/.local/share/uv/tools/ruff/bin/ruff", false},
		{std, OpFileWrite, "~/.local/share/uv/python/cpython/bin/python3", false},
		{std, OpFileWrite, "~/code/app/main.go", false},
		{withProject, OpFileWrite, "~/code/app/main.go", true},
		{withProject, OpFileWrite, "~/code/other/main.go", false},

		// Dotenv files, wherever they are.
		{std, OpFileRead, "~/code/app/.env", false},
		{std, OpFileRead, "~/code/app/.env.local", false},
		{std, OpFileRead, "~/code/app/.envrc", false},
		{withProject, OpFileRead, "~/code/app/.env", false},
		{withProject, OpFileWrite, "~/code/app/.env", false},
		{std, OpFileRead, "~/code/app/.env.example", true},
		{std, OpFileRead, "~/code/app/.environment", true},
		{std, OpFileRead, "~/code/app/prod.env.ts", true},

		// Credentials of developer tools and every browser profile.
		{std, OpFileRead, "~/.config/gh/hosts.yml", false},
		{std, OpFileRead, "~/.docker/config.json", false},
		{std, OpFileRead, "~/.git-credentials", false},
		{std, OpFileRead, "~/Library/Application Support/Google/Chrome/Profile 1/Cookies", false},
		{std, OpFileRead, "~/Library/Application Support/Arc/User Data/Profile 2/Login Data", false},
		{std, OpFileRead, "~/Library/Application Support/BraveSoftware/Brave-Browser/Profile 3/Cookies", false},

		// A broad workspace must not allow turning the protection off.
		{wholeHome, OpFileWrite, "~/.riskcontrol/policy.json", false},
		{wholeHome, OpFileWrite, "~/.claude.json", false},
		{wholeHome, OpFileWrite, "~/.cursor/mcp.json", false},
		{wholeHome, OpFileWrite, "~/.profile", false},
	}
	for _, tc := range cases {
		ev, err := EvaluateAccess(tc.spec, nil, home, tc.op, tc.path, "en")
		if err != nil {
			t.Fatal(err)
		}
		if ev.Allowed != tc.want {
			t.Errorf("%s %s (workdir %q): allowed=%v, want %v (%s)", tc.op, tc.path, tc.spec.WorkDir, ev.Allowed, tc.want, ev.MatchedRule)
		}
	}
}

func TestRelocatedPackageCaches(t *testing.T) {
	const home = "/Users/alice"
	canWrite := func(path string) bool {
		t.Helper()
		ev, err := EvaluateAccess(model.SandboxProfileSpec{Preset: PresetStandard}, nil, home, OpFileWrite, path, "en")
		if err != nil {
			t.Fatal(err)
		}
		return ev.Allowed
	}

	t.Setenv("npm_config_cache", "/Volumes/dev/npm-cache")
	t.Setenv("XDG_CACHE_HOME", "/Users/alice/xdg")
	for path, want := range map[string]bool{
		"/Volumes/dev/npm-cache/_npx/x": true,
		"/Volumes/dev/other":            false,
		"/Users/alice/xdg/uv/x":         true,
		"/Users/alice/xdg/other/x":      false,
	} {
		if got := canWrite(path); got != want {
			t.Errorf("write %s = %v, want %v", path, got, want)
		}
	}

	for _, broad := range []string{"/", "/Users", home, "relative"} {
		t.Setenv("npm_config_cache", broad)
		if canWrite(home + "/code/main.go") {
			t.Errorf("npm_config_cache=%s must not open the home directory", broad)
		}
	}
	t.Setenv("npm_config_cache", home+"/.ssh")
	if canWrite(home + "/.ssh/authorized_keys") {
		t.Error("credential rules must win over a relocated cache")
	}
}

func TestZDotDirIsNotWritable(t *testing.T) {
	home := t.TempDir()
	zdot := filepath.Join(home, ".config", "zsh")
	if err := os.MkdirAll(zdot, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".zshenv"), []byte("export ZDOTDIR=~/.config/zsh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	spec := model.SandboxProfileSpec{Preset: PresetStandard, WorkDir: filepath.Join(home, ".config")}
	ev, err := EvaluateAccess(spec, nil, home, OpFileWrite, filepath.Join(zdot, ".zshrc"), "en")
	if err != nil {
		t.Fatal(err)
	}
	if ev.Allowed {
		t.Fatalf("the zsh startup file in use is writable: %+v", ev)
	}
}

func TestProfileDeniesSymlinkTargets(t *testing.T) {
	tmp, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	home, real := filepath.Join(tmp, "home"), filepath.Join(tmp, "dotfiles", "aws")
	for _, d := range []string{home, real} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(real, filepath.Join(home, ".aws")); err != nil {
		t.Fatal(err)
	}
	res, err := GenerateProfile(model.SandboxProfileSpec{Preset: PresetStandard}, nil, home, "en")
	if err != nil {
		t.Fatal(err)
	}
	if want := "(deny file-read* file-write* (subpath " + quoteSBPLString(real) + "))"; !strings.Contains(res.SBPL, want) {
		t.Fatalf("profile lacks %s", want)
	}
}

func TestWrapWorkDir(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	project := filepath.Join(home, "app")
	if err := os.MkdirAll(project, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(home, "mcp.json")
	if err := os.WriteFile(cfg, []byte(`{"mcpServers":{"fs":{"command":"npx","args":["-y","fs@1.0.0"]}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	id := stableAIID("ai:cursor:mcp", "fs", cfg, "")
	report := &model.ScanReport{AIAssets: []model.AIAsset{{
		ID: id, Client: "cursor", AssetType: "mcp_server", Name: "fs", ConfigPath: cfg,
		Transport: "stdio", Command: "npx", Args: []string{"-y", "fs@1.0.0"},
	}}}
	mgr, err := NewMCPManager(MCPOptions{StateDir: filepath.Join(tmp, "state"), HomeDir: home, BinaryPath: "/opt/riskctl"})
	if err != nil {
		t.Fatal(err)
	}
	args := func() []string {
		t.Helper()
		var c struct {
			MCPServers map[string]struct{ Args []string } `json:"mcpServers"`
		}
		data, err := os.ReadFile(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, &c); err != nil {
			t.Fatal(err)
		}
		return c.MCPServers["fs"].Args
	}

	for _, bad := range []string{"/", "~", tmp, filepath.Join(home, "missing"), cfg} {
		if _, err := mgr.Wrap(report, id, PresetStandard, bad, "en"); err == nil {
			t.Errorf("workdir %q must be rejected", bad)
		}
	}
	if got := args(); len(got) != 2 {
		t.Fatalf("rejected wrap changed the config: %v", got)
	}

	if _, err := mgr.Wrap(report, id, PresetStandard, "~/app", "en"); err != nil {
		t.Fatal(err)
	}
	want := []string{"sandbox", "exec", "--preset", "standard", "--workdir", project, "--", "npx", "-y", "fs@1.0.0"}
	if got := args(); !reflect.DeepEqual(got, want) {
		t.Fatalf("args = %v, want %v", got, want)
	}

	// Changing only the preset keeps the workspace.
	res, err := mgr.Wrap(report, id, PresetStrict, "", "en")
	if err != nil {
		t.Fatal(err)
	}
	if res.WorkDir != project {
		t.Fatalf("workdir lost on re-wrap: %+v", res)
	}
	statuses, err := mgr.ListStatus(report, "en")
	if err != nil || len(statuses) != 1 || statuses[0].WorkDir != project || statuses[0].OriginalCommand != "npx" {
		t.Fatalf("status = %+v, err = %v", statuses, err)
	}

	if _, err := mgr.Wrap(report, id, PresetStrict, NoWorkDir, "en"); err != nil {
		t.Fatal(err)
	}
	want = []string{"sandbox", "exec", "--preset", "strict", "--", "npx", "-y", "fs@1.0.0"}
	if got := args(); !reflect.DeepEqual(got, want) {
		t.Fatalf("after removing the workspace: args = %v, want %v", got, want)
	}

	if _, err := mgr.Unwrap(id, "en"); err != nil {
		t.Fatal(err)
	}
	if got := args(); !reflect.DeepEqual(got, []string{"-y", "fs@1.0.0"}) {
		t.Fatalf("unwrap left %v", got)
	}
}
