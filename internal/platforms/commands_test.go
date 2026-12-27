package platforms

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func putCommand(t *testing.T, dir, name string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		name += ".cmd"
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

// noCommands: nothing on PATH, and nothing from this computer's shared folders.
func noCommands(t *testing.T) {
	savedLook, savedDirs := lookPath, systemCommandDirs
	t.Cleanup(func() { lookPath, systemCommandDirs = savedLook, savedDirs })
	lookPath = func(string) (string, error) { return "", exec.ErrNotFound }
	systemCommandDirs = nil
	for _, name := range []string{"COPILOT_HOME", "CODEX_HOME", "OPENCLAW_HOME", "OPENCLAW_STATE_DIR", "OPENCLAW_CONFIG_PATH"} {
		t.Setenv(name, "")
	}
}

// Every platform connect drives by its command finds it off PATH.
func TestEveryPlatformCommandIsFoundOffPath(t *testing.T) {
	noCommands(t)
	for platform, command := range map[string]string{"claude-code": "claude", "codex": "codex", "openclaw": "openclaw", "nanoclaw": "ncl"} {
		home := t.TempDir()
		bin := putCommand(t, filepath.Join(home, ".local", "bin"), command)
		var ran []string
		run := func(_ context.Context, name string, _ ...string) ([]byte, error) {
			if name != bin {
				return nil, &exec.Error{Name: name, Err: exec.ErrNotFound}
			}
			ran = append(ran, name)
			return nil, errors.New("answered")
		}
		a, err := New(platform, Options{Home: home, Runner: run})
		if err != nil {
			t.Fatal(err)
		}
		if installer, ok := a.(McpInstaller); ok {
			installer.McpChanges(context.Background(), []string{platform + "@x"})
		}
		_, _, _ = a.Discover(context.Background())
		if len(ran) == 0 {
			t.Errorf("%s: %s was never run from %s", platform, command, bin)
		}
	}
}

// Copilot, Cursor and the rest are set up through a file; their command is one
// sign they are here, wherever it was installed.
func TestAFilePlatformIsFoundByItsCommandOffPath(t *testing.T) {
	noCommands(t)
	for platform, command := range map[string]string{"copilot": "copilot", "cursor": "cursor-agent"} {
		home := t.TempDir()
		if newFileAgent(platform, Options{Home: home}).installed() {
			t.Fatalf("%s is not here yet", platform)
		}
		putCommand(t, filepath.Join(home, ".npm-global", "bin"), command)
		if !newFileAgent(platform, Options{Home: home}).installed() {
			t.Errorf("%s: %s off PATH counts as installed", platform, command)
		}
	}
}

func TestACommandOnPathIsRunAsItIs(t *testing.T) {
	noCommands(t)
	home := t.TempDir()
	putCommand(t, filepath.Join(home, ".local", "bin"), "codex")
	var ran []string
	run := findingRunner(func(_ context.Context, name string, _ ...string) ([]byte, error) {
		ran = append(ran, name)
		return nil, errors.New("it ran and failed")
	}, home)
	_, _ = run(context.Background(), "codex")
	if strings.Join(ran, ",") != "codex" {
		t.Fatalf("a command that ran is not run again from elsewhere: %v", ran)
	}
}

// The node beside a tool runs it, not an older one earlier on PATH.
func TestAToolRunsWithTheNodeBesideIt(t *testing.T) {
	old, own := t.TempDir(), t.TempDir()
	write := func(dir, name, body string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
		return path
	}
	var tool string
	if runtime.GOOS == "windows" {
		write(old, "fakenode.cmd", "@echo old\r\n")
		write(own, "fakenode.cmd", "@echo own\r\n")
		tool = write(own, "tool.cmd", "@call fakenode\r\n")
	} else {
		write(old, "fakenode", "#!/bin/sh\necho old\n")
		write(own, "fakenode", "#!/bin/sh\necho own\n")
		tool = write(own, "tool", "#!/bin/sh\nexec fakenode\n")
	}
	t.Setenv("PATH", old+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, err := execOnce(context.Background(), tool)
	if err != nil || strings.TrimSpace(string(out)) != "own" {
		t.Fatalf("%q %v", out, err)
	}
}

func TestNvmNewestVersionFirst(t *testing.T) {
	home := t.TempDir()
	for _, v := range []string{"v9.11.2", "v22.4.1", "v20.19.0"} {
		if err := os.MkdirAll(filepath.Join(home, ".nvm", "versions", "node", v, "bin"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	dirs := nvmDirs(home)
	if len(dirs) != 3 || !strings.Contains(dirs[0], "v22") || !strings.Contains(dirs[2], "v9") {
		t.Fatalf("%v", dirs)
	}
}
