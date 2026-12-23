package gateway

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"riskcontrol/internal/config"
)

// TestPythonShimDispatch runs the generated script with stand-ins for RiskControl and Python.
func TestPythonShimDispatch(t *testing.T) {
	tmp := t.TempDir()
	guard, realDir := filepath.Join(tmp, "guard bin", "riskctl"), filepath.Join(tmp, "real bin")
	show := "for a in \"$@\"; do printf ' [%s]' \"$a\"; done\n"
	mustWrite(t, guard, "#!/bin/sh\nprintf guard\n"+show, 0o755)
	mustWrite(t, filepath.Join(realDir, "python3"), "#!/bin/sh\nprintf real\n"+show+"exit 7\n", 0o755)
	opts := ShimOptions{StateDir: filepath.Join(tmp, "state $x"), HomeDir: filepath.Join(tmp, "home"), BinaryPath: guard}
	st, err := EnableShims(opts, config.InterceptModeA)
	if err != nil {
		t.Fatal(err)
	}
	shim := filepath.Join(st.ShimDir, "python3")
	// The same directory under another name must not make the shim call itself.
	alias := filepath.Join(tmp, "alias")
	if err := os.Symlink(st.ShimDir, alias); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		args  []string
		guard bool
	}{
		{[]string{"-m", "pip", "install", "a b", "*"}, true},
		{[]string{"-mpip", "install", "x"}, true},
		{[]string{"-Im", "pip", "install", "x"}, true},
		{[]string{"-u", "-W", "ignore", "-X", "dev", "-m", "pip", "install", "x"}, true},
		{[]string{"-m", "pip._internal", "install", "x"}, true},
		{[]string{"-m", "pipx", "run", "x"}, true},
		{[]string{"-m", "uv", "add", "x"}, true},
		{nil, false},
		{[]string{"-"}, false},
		{[]string{"-V"}, false},
		{[]string{"-m", "pipeline"}, false},
		{[]string{"-m", "http.server", "8000"}, false},
		{[]string{"a script.py", "-m", "pip", "", "*"}, false},
		{[]string{"-c", "print(1)", "-m", "pip"}, false},
		{[]string{"-Ic", "print(1)", "-m", "pip"}, false},
		{[]string{"-W", "-m", "script.py"}, false},
	}
	for _, tc := range cases {
		cmd := exec.Command(shim, tc.args...)
		cmd.Dir = tmp
		cmd.Env = []string{"PATH=" + strings.Join([]string{st.ShimDir, alias, realDir, "/usr/bin", "/bin"}, ":")}
		out, err := cmd.Output()
		want, wantArgs, wantCode := "real", tc.args, 7
		if tc.guard {
			want, wantArgs, wantCode = "guard", append([]string{"intercept", "python3", "--"}, tc.args...), 0
		}
		for _, a := range wantArgs {
			want += " [" + a + "]"
		}
		if string(out) != want {
			t.Errorf("python3 %q ran %q, want %q (err %v)", tc.args, out, want, err)
		}
		if code := cmd.ProcessState.ExitCode(); code != wantCode {
			t.Errorf("python3 %q: exit %d, want %d", tc.args, code, wantCode)
		}
	}

	cmd := exec.Command(shim, "x.py")
	cmd.Env = []string{"PATH=" + st.ShimDir}
	if err := cmd.Run(); err == nil || cmd.ProcessState.ExitCode() != 127 {
		t.Errorf("without python3: exit %d, want 127", cmd.ProcessState.ExitCode())
	}
}
