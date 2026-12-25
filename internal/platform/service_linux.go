package platform

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
)

// ServiceName is the systemd unit name (and the Windows service name).
const ServiceName = "moley"

var (
	//go:embed systemd/moley.service
	unitService string
	//go:embed systemd/moley-killswitch.service
	unitKillSwitch string
	//go:embed polkit/moley.rules
	polkitRules string
)

// systemFiles are what the service needs from systemd and polkit, by path,
// for exe. Packages ship their own copies under /usr.
func systemFiles(exe string) map[string]string {
	return map[string]string{
		"/etc/systemd/system/moley.service":            strings.ReplaceAll(unitService, "@EXE@", exe),
		"/etc/systemd/system/moley-killswitch.service": strings.ReplaceAll(unitKillSwitch, "@EXE@", exe),
		"/etc/polkit-1/rules.d/moley.rules":            polkitRules,
	}
}

// RunService reports false: systemd runs the service in the foreground
// and stops it with SIGTERM, which the caller already handles.
func RunService(func(context.Context) error) (bool, error) { return false, nil }

// InstallService sets up the system service: the moley user and group, its
// key and system files (unless a package brought those). The users in allow
// join the moley group, whose members may control the service.
func InstallService(exe string, allow []string) error {
	if os.Geteuid() != 0 {
		return errors.New("run it with sudo")
	}
	if uid := firstEnv("SUDO_UID", "PKEXEC_UID"); uid != "" {
		if c, err := net.Dial("unix", "/run/user/"+uid+"/moley.sock"); err == nil {
			c.Close()
			return errors.New("your own Moley daemon is running and holds the proxy port: run `moley stop` first")
		}
	}
	if err := run("getent", "group", "moley"); err != nil {
		if err := run("groupadd", "--system", "moley"); err != nil {
			return err
		}
	}
	if err := run("getent", "passwd", "moley"); err != nil {
		if err := run("useradd", "--system", "--gid", "moley", "--home-dir", SystemDataDir(), "--no-create-home",
			"--shell", "/usr/sbin/nologin", "moley"); err != nil {
			return err
		}
	}
	for _, u := range allow {
		if err := run("usermod", "--append", "--groups", "moley", u); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(SystemDataDir(), 0o700); err != nil {
		return err
	}
	if err := (Sealer{systemKeyFile}).ensureKey(); err != nil {
		return err
	}
	if err := run("chown", "-R", "moley:moley", SystemDataDir(), filepath.Dir(systemKeyFile)); err != nil {
		return err
	}
	if _, err := os.Stat("/usr/lib/systemd/system/moley.service"); err != nil {
		for path, content := range systemFiles(exe) {
			if _, err := os.Stat(filepath.Dir(path)); err != nil {
				continue // no polkit here
			}
			if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
				return err
			}
		}
	}
	if err := run("systemctl", "daemon-reload"); err != nil {
		return err
	}
	return run("systemctl", "enable", "moley-killswitch.service", "moley.service")
}

// UninstallService stops and removes the service and lifts a persistent
// kill switch.
func UninstallService() error {
	if os.Geteuid() != 0 {
		return errors.New("run it with sudo")
	}
	_ = run("systemctl", "disable", "--now", "moley.service", "moley-killswitch.service")
	for path := range systemFiles("") {
		_ = removeIfExists(path)
	}
	_ = run("systemctl", "daemon-reload")
	return SetKillSwitch("off", "")
}

// ServiceInstalled reports whether the moley unit is known to systemd.
func ServiceInstalled() bool {
	for _, dir := range []string{"/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"} {
		if _, err := os.Stat(filepath.Join(dir, "moley.service")); err == nil {
			return true
		}
	}
	return false
}

// StartService starts the service, or starts it over: one that is still
// stopping (`moley stop` returns at once) counts as running to systemd, and one
// that was just upgraded has to run its new version.
func StartService() error { return run("systemctl", "restart", "moley.service") }

// CurrentUser names the user who ran this through sudo or pkexec (the
// tray app), for InstallService's allow list.
func CurrentUser() (string, error) {
	if u := os.Getenv("SUDO_USER"); u != "" {
		return u, nil
	}
	if uid := os.Getenv("PKEXEC_UID"); uid != "" {
		u, err := user.LookupId(uid)
		if err != nil {
			return "", err
		}
		return u.Username, nil
	}
	return "", errors.New("can't tell who to admit: run it with sudo from your own account")
}

// InstallerUserState is the per-user state of whoever ran sudo, and its
// sealer.
func InstallerUserState() (string, Sealer, error) {
	name, err := CurrentUser()
	if err != nil {
		dir, err := UserDataDir()
		return dir, Sealer{userKeyFile()}, err
	}
	u, err := user.Lookup(name)
	if err != nil {
		return "", Sealer{}, err
	}
	return filepath.Join(u.HomeDir, ".config", "moley"),
		Sealer{filepath.Join(u.HomeDir, ".local", "share", "moley", "seal.key")}, nil
}

func run(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func firstEnv(keys ...string) string {
	for _, k := range keys {
		if v := os.Getenv(k); v != "" {
			return v
		}
	}
	return ""
}
