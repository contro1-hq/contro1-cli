package platforms

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
)

/*
WHERE A PLATFORM'S COMMAND IS WHEN PATH DOES NOT SAY.

A terminal opened before the install, or inside an app, often lacks the folder
an installer has just added to PATH. Connect then said the command was missing
while the person was using the agent. Every platform goes through here, so one
of them is not found where another is.
*/

// systemCommandDirs are the shared install folders; a variable for tests.
var systemCommandDirs = []string{"/opt/homebrew/bin", "/usr/local/bin"}

// commandDirs are the folders installers use, the most specific first.
func commandDirs(home, name string) []string {
	var dirs []string
	// Root never runs a program out of somebody's home folder.
	if home != "" && os.Geteuid() != 0 {
		in := func(parts ...string) { dirs = append(dirs, filepath.Join(append([]string{home}, parts...)...)) }
		in(".local", "bin")
		in("."+name, "local") // Claude Code's own
		in("."+name, "bin")   // OpenCode, OpenClaw
		in(".npm-global", "bin")
		in(".bun", "bin")
		in(".volta", "bin")
		if runtime.GOOS == "windows" {
			in("AppData", "Roaming", "npm")
			in("AppData", "Local", "pnpm")
		} else {
			in("Library", "pnpm")
			in(".local", "share", "pnpm")
			dirs = append(dirs, nvmDirs(home)...)
		}
	}
	if runtime.GOOS != "windows" {
		dirs = append(dirs, systemCommandDirs...)
	}
	return dirs
}

// nvmDirs are nvm's Node versions, newest first.
func nvmDirs(home string) []string {
	dirs, _ := filepath.Glob(filepath.Join(home, ".nvm", "versions", "node", "v*", "bin"))
	version := func(dir string) (n [3]int) {
		for i, part := range strings.SplitN(strings.TrimPrefix(filepath.Base(filepath.Dir(dir)), "v"), ".", 3) {
			n[i], _ = strconv.Atoi(part)
		}
		return n
	}
	sort.SliceStable(dirs, func(i, j int) bool {
		a, b := version(dirs[i]), version(dirs[j])
		for k := range a {
			if a[k] != b[k] {
				return a[k] > b[k]
			}
		}
		return false
	})
	return dirs
}

// offPath is the command in one of those folders, or "".
func offPath(home, name string) string {
	if name == "" || strings.ContainsAny(name, `/\`) {
		return ""
	}
	names := []string{name}
	if runtime.GOOS == "windows" {
		names = []string{name + ".exe", name + ".cmd"}
	}
	for _, dir := range commandDirs(home, name) {
		for _, file := range names {
			path := filepath.Join(dir, file)
			info, err := os.Stat(path)
			if err == nil && !info.IsDir() && (runtime.GOOS == "windows" || info.Mode()&0o111 != 0) {
				return path
			}
		}
	}
	return ""
}

// HasCommand says whether a command is on this computer, on PATH or not.
func HasCommand(home, name string) bool {
	if _, err := lookPath(name); err == nil {
		return true
	}
	return offPath(home, name) != ""
}

// findingRunner runs a command by name, else from where its installer put it.
func findingRunner(run Runner, home string) Runner {
	return func(ctx context.Context, name string, args ...string) ([]byte, error) {
		out, err := run(ctx, name, args...)
		if !errors.Is(err, exec.ErrNotFound) {
			return out, err
		}
		if path := offPath(home, name); path != "" {
			return run(ctx, path, args...)
		}
		return out, err
	}
}

// execOnce runs one program. A program named by its full path gets its own
// folder first on PATH: a Node tool installed there starts with "env node",
// and the node it was installed with is beside it, not an older one elsewhere.
func execOnce(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	if filepath.IsAbs(name) {
		cmd.Env = append(os.Environ(), "PATH="+filepath.Dir(name)+string(os.PathListSeparator)+os.Getenv("PATH"))
	}
	return cmd.Output()
}
