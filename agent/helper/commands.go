package helper

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"syscall"
	"time"

	"github.com/openspug/spug-agent/agent/discovery"
)

type stderr []byte

func (b *stderr) Write(p []byte) (int, error) {
	*b = append(*b, p[:min(len(p), 8192-len(*b))]...)
	return len(p), nil
}

func run(path string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}
	var buf stderr
	cmd.Stderr = &buf
	err := cmd.Run()
	return buf, err
}

var (
	nginxError  = regexp.MustCompile(`(?:^|[[:space:]])(?:/[^/[:space:]:]+)*/([A-Za-z0-9_][A-Za-z0-9_.-]{0,254}):([1-9][0-9]{0,8})(?:[[:space:]]|$)`)
	apacheError = regexp.MustCompile(`line ([1-9][0-9]{0,8}) of (?:/[^/[:space:]:]+)*/([A-Za-z0-9_][A-Za-z0-9_.-]{0,254}):`)
)

func (s *service) systemctl() string {
	for _, rel := range []string{"usr/bin/systemctl", "bin/systemctl"} {
		candidate := filepath.Join(s.root, rel)
		fi, err := os.Lstat(candidate)
		if err == nil && fi.Mode().IsRegular() && fi.Mode()&0111 != 0 && s.trusted(candidate) {
			return candidate
		}
	}
	return filepath.Join(s.root, "usr/bin/systemctl")
}

func (s *service) action(i discovery.Instance, reload bool, out *Result) error {
	if !s.trusted(i.Config) {
		return unsafe
	}
	if reload {
		lock, err := os.Open(i.Config)
		if err != nil {
			return unsafe
		}
		defer lock.Close()
		if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
			return failure("INSTANCE_BUSY")
		}
		if err := s.managed(); err != nil {
			return err
		}
	}
	path := i.Binary
	var args []string
	if reload && i.MainPID > 0 && slices.Contains([]string{"nginx", "openresty", "apache2", "httpd", "caddy", "haproxy", "postfix", "dovecot"}, i.Unit) {
		path = s.systemctl()
		args = []string{"reload", i.Unit + ".service"}
	} else {
		switch i.Type {
		case "nginx":
			args = []string{"-t"}
			if reload {
				args = []string{"-s", "reload"}
			}
			args = append(args, "-c", i.Config)
			if i.Prefix != "" {
				if !s.trusted(i.Prefix) {
					return unsafe
				}
				args = append(args, "-p", i.Prefix)
			}
		case "apache":
			args = []string{"-t", "-f", i.Config}
			if reload {
				args = []string{"-k", "graceful", "-f", i.Config}
			}
		case "caddy":
			args = []string{"validate", "--config", i.Config}
			if reload {
				args[0] = "reload"
			}
		case "files_hook":
			if !reload {
				path = i.Config
			}
		case "haproxy":
			if reload {
				return failure("NO_RELOAD_STRATEGY")
			}
			args = []string{"-c", "-f", i.Config}
		case "postfix", "dovecot":
			if reload {
				return failure("NO_RELOAD_STRATEGY")
			}
			args = []string{"-n"}
		default:
			return invalid
		}
	}
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Mode()&0111 == 0 || !s.trusted(path) {
		return failure("UNTRUSTED_PROGRAM")
	}
	output, err := s.run(path, args...)
	if err == nil {
		return nil
	}
	if reload {
		return failure("RELOAD_FAILED")
	}
	if m := nginxError.FindSubmatch(output); m != nil {
		out.ErrorFile = string(m[1])
		out.ErrorLine, _ = strconv.Atoi(string(m[2]))
	} else if m := apacheError.FindSubmatch(output); m != nil {
		out.ErrorFile = string(m[2])
		out.ErrorLine, _ = strconv.Atoi(string(m[1]))
	}
	return failure("CONFIG_TEST_FAILED")
}
