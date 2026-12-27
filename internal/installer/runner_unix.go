//go:build unix

package installer

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"runtime"
	"strings"

	"github.com/contro1-hq/contro1-cli/internal/brokerpaths"
)

// ErrNeedsElevation: the caller reports needs_local_confirmation with a
// `sudo contro1 ...` next command. The CLI never stores or asks for a password.
var ErrNeedsElevation = errors.New("installer: root is required")

func IsElevated() bool { return os.Geteuid() == 0 }

// SystemRunner applies a Linux (systemd) or macOS (launchd, unverified) plan.
type SystemRunner struct{}

func (SystemRunner) Steps(plan InstallPlan) ([]Step, error) {
	if !IsElevated() {
		return nil, ErrNeedsElevation
	}
	var steps []Step
	serviceUser := brokerpaths.LinuxUser
	if runtime.GOOS == "darwin" {
		serviceUser = brokerpaths.DarwinUser
	}
	steps = append(steps, Step{
		ID:      "user",
		Existed: func() (bool, error) { _, err := user.Lookup(serviceUser); return err == nil, nil },
		Do: func() error {
			if runtime.GOOS == "darwin" {
				return createDarwinUser(serviceUser)
			}
			return run("useradd", "--system", "--no-create-home", "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", serviceUser)
		},
		Undo: func() error {
			if runtime.GOOS == "darwin" {
				return run("dscl", ".", "-delete", "/Users/"+serviceUser)
			}
			return run("userdel", serviceUser)
		},
	})
	for _, d := range plan.Dirs {
		d := d
		installDir := func() error {
			owner, group, hasGroup := strings.Cut(d.Owner, ":")
			args := []string{"-d", "-o", owner}
			if hasGroup {
				args = append(args, "-g", group)
			}
			args = append(args, "-m", d.Mode, d.Path)
			return run("install", args...)
		}
		steps = append(steps, Step{
			ID:      "dir:" + d.Path,
			Existed: func() (bool, error) { _, err := os.Stat(d.Path); return err == nil, nil },
			Do:      installDir,
			Undo:    func() error { return os.RemoveAll(d.Path) },
		})
		if runtime.GOOS == "darwin" {
			// A previous install may have left this directory owned by root or
			// inaccessible through a parent. Reconcile existing directories too;
			// this step has no Undo so a failed repair never deletes old state.
			steps = append(steps, Step{ID: "dir-access:" + d.Path, Do: func() error {
				if err := installDir(); err != nil {
					return err
				}
				if err := run("chown", d.Owner, d.Path); err != nil {
					return err
				}
				return run("chmod", d.Mode, d.Path)
			}})
		}
	}
	steps = append(steps, Step{
		ID: "binary",
		Do: func() error {
			if err := keepPrevious(plan.Binary.Dest); err != nil {
				return err
			}
			return run("install", binaryInstallArgs(runtime.GOOS, plan.Binary.Source, plan.Binary.Dest)...)
		},
		Undo: func() error {
			// A failed upgrade puts the working binary back and restarts the
			// service on it, instead of leaving no service at all.
			if restorePrevious(plan.Binary.Dest) {
				if runtime.GOOS == "darwin" {
					return run("launchctl", "kickstart", "-k", "system/com.contro1.broker")
				}
				return run("systemctl", "restart", "contro1-broker.service")
			}
			return os.Remove(plan.Binary.Dest)
		},
	})
	for _, f := range plan.Files {
		f := f
		steps = append(steps, Step{
			ID: "file:" + f.Path,
			Existed: func() (bool, error) {
				raw, err := os.ReadFile(f.Path)
				return err == nil && string(raw) == f.Content, nil
			},
			Do:   func() error { return os.WriteFile(f.Path, []byte(f.Content), 0o644) },
			Undo: func() error { return os.Remove(f.Path) },
		})
	}
	if runtime.GOOS == "darwin" {
		steps = append(steps, Step{ID: "launchd", Existed: func() (bool, error) {
			return exec.Command("launchctl", "print", "system/com.contro1.broker").Run() == nil, nil
		}, Do: func() error {
			return run("launchctl", "bootstrap", "system", "/Library/LaunchDaemons/com.contro1.broker.plist")
		}, Undo: func() error { return run("launchctl", "bootout", "system/com.contro1.broker") }})
		// An upgrade replaced the binary under a running daemon; -k restarts it on the new one.
		steps = append(steps, Step{ID: "restart", Do: func() error {
			return run("launchctl", "kickstart", "-k", "system/com.contro1.broker")
		}})
	} else {
		steps = append(steps,
			Step{ID: "daemon-reload", Do: func() error { return run("systemctl", "daemon-reload") }},
			// Existed on an upgrade: a rollback of a failed update must not
			// disable the service the computer already had.
			Step{ID: "enable",
				Existed: func() (bool, error) {
					return exec.Command("systemctl", "is-enabled", "--quiet", "contro1-broker.service").Run() == nil, nil
				},
				Do:   func() error { return run("systemctl", "enable", "--now", "contro1-broker.service") },
				Undo: func() error { return run("systemctl", "disable", "--now", "contro1-broker.service") }},
			// enable --now leaves an already running service on the OLD binary after
			// an upgrade replaced it; restart starts it on the new one either way.
			Step{ID: "restart", Do: func() error { return run("systemctl", "restart", "contro1-broker.service") }},
		)
	}
	steps = append(steps, Step{ID: "binary-cleanup", Do: func() error { dropPrevious(plan.Binary.Dest); return nil }})
	return steps, nil
}

func createDarwinUser(name string) error {
	// UNVERIFIED on macOS: a hidden system account with no shell and no home.
	for _, args := range [][]string{
		{".", "-create", "/Users/" + name},
		{".", "-create", "/Users/" + name, "UserShell", "/usr/bin/false"},
		{".", "-create", "/Users/" + name, "UniqueID", "398"},
		{".", "-create", "/Users/" + name, "PrimaryGroupID", "20"},
		{".", "-create", "/Users/" + name, "NFSHomeDirectory", "/var/empty"},
		{".", "-create", "/Users/" + name, "IsHidden", "1"},
	} {
		if err := run("dscl", args...); err != nil {
			return err
		}
	}
	return nil
}

func run(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// RunElevated runs only the service setup step as root, through sudo. The rest
// of contro1 connect stays the person who ran it, so the connection state, the
// platform CLI and the identity allowed to reach each endpoint are theirs and
// not root's.
//
// With cached sudo credentials it runs without a prompt. Without them it asks
// for the password at the terminal; with no terminal (an agent) it returns
// ErrNeedsElevation and the caller hands back a command a person runs.
func RunElevated(args []string) (int, error) {
	exe, err := os.Executable()
	if err != nil {
		return -1, err
	}
	sudo, err := exec.LookPath("sudo")
	if err != nil {
		return -1, ErrNeedsElevation
	}
	argv := append([]string{"--", exe}, args...)
	if exec.Command(sudo, "-n", "true").Run() == nil {
		cmd := exec.Command(sudo, append([]string{"-n"}, argv...)...)
		cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
		return exitCode(cmd.Run())
	}
	if info, err := os.Stdin.Stat(); err != nil || info.Mode()&os.ModeCharDevice == 0 {
		return -1, ErrNeedsElevation
	}
	fmt.Fprintln(os.Stderr, "The Contro1 service keeps the agent's key where the agent cannot read it. Setting it up needs this computer's administrator password, not your Contro1 password.")
	cmd := exec.Command(sudo, append([]string{"-p", passwordPrompt(runtime.GOOS)}, argv...)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stderr, os.Stderr
	code, err := exitCode(cmd.Run())
	if err == nil && code == 1 {
		// sudo's own exit status for a refused or failed authentication.
		return code, ErrElevationDeclined
	}
	return code, err
}

// passwordPrompt says which password sudo wants and that typing it shows
// nothing. "Password:" alone, right after a Contro1 sign-in, read as the
// Contro1 password, and three wrong guesses ended a first connection.
func passwordPrompt(goos string) string {
	if goos == "darwin" {
		return "Password you use to unlock this Mac (nothing shows as you type): "
	}
	return "Password for %p on this computer (nothing shows as you type): "
}

// ElevationDeclinedMessage is what a refused sudo means and how to get past it.
func ElevationDeclinedMessage() string {
	if runtime.GOOS == "darwin" {
		return "The Mac password was not accepted, so nothing was set up. Use the password that unlocks this Mac, and check Caps Lock and the keyboard language. This Mac user must be an administrator (System Settings > Users & Groups)."
	}
	return "The administrator password was not accepted, so nothing was set up. Use this computer's password, and check Caps Lock and the keyboard language. This user must be allowed to use sudo."
}

func exitCode(err error) (int, error) {
	if err == nil {
		return 0, nil
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exit.ExitCode(), nil
	}
	return -1, err
}

// SudoHint builds the next command when no terminal can answer a sudo prompt:
// a person caches their credentials once, then the same command runs through.
func SudoHint(command string) string { return "sudo -v && " + command }

// ServiceStatus is used by doctor.
func ServiceStatus() (installed, running, automatic bool, account string) {
	if runtime.GOOS == "darwin" {
		loaded := exec.Command("launchctl", "print", "system/com.contro1.broker").Run() == nil
		socket := strings.TrimPrefix(brokerpaths.Production("darwin").ControlEndpoint, "unix://")
		info, err := os.Lstat(socket)
		running := loaded && err == nil && info.Mode()&os.ModeSocket != 0
		return loaded, running, loaded, brokerpaths.DarwinUser
	}
	installed = exec.Command("systemctl", "cat", "contro1-broker.service").Run() == nil
	running = exec.Command("systemctl", "is-active", "--quiet", "contro1-broker.service").Run() == nil
	automatic = exec.Command("systemctl", "is-enabled", "--quiet", "contro1-broker.service").Run() == nil
	return installed, running, automatic, brokerpaths.LinuxUser
}

// InstalledServiceDefinition is the text of the installed service definition
// (the systemd unit or the launchd plist), "" when there is none. Both are
// readable by every user.
func InstalledServiceDefinition() string {
	p := "/etc/systemd/system/contro1-broker.service"
	if runtime.GOOS == "darwin" {
		p = "/Library/LaunchDaemons/com.contro1.broker.plist"
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return string(raw)
}
