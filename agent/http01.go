package agent

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
)

const challengeTTL = 15 * time.Minute

var challengeToken = regexp.MustCompile(`^[A-Za-z0-9_-]{1,256}$`)

func validChallenge(token, body string) bool {
	key, ok := strings.CutPrefix(body, token+".")
	return ok && challengeToken.MatchString(token) && challengeToken.MatchString(key)
}

func challengeRoot(state string) (rootDir string, parts []string) {
	if filepath.Clean(state) == defaultStateDir {
		return "/var/lib/spug-http01", nil
	}
	return state, []string{"http01"}
}

func challengeBase(state string) string {
	root, parts := challengeRoot(state)
	return filepath.Join(root, filepath.Join(parts...))
}

// Pin each directory before descending. Never follow a path supplied by a
// task, or a symlink planted in the public challenge hierarchy.
func challengeDir(state string, id uuid.UUID, create bool) (*os.Root, error) {
	if id == uuid.Nil {
		return nil, invalidConfig
	}
	rootDir, parts := challengeRoot(state)
	// OpenRoot follows a symlink at its starting path.
	info, err := os.Lstat(rootDir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode()&0022 != 0 {
		return nil, invalidConfig
	}
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return nil, err
	}
	for _, part := range append(parts, id.String(), ".well-known", "acme-challenge") {
		if create {
			if err = root.Mkdir(part, 0755); err != nil && !os.IsExist(err) {
				root.Close()
				return nil, err
			}
		}
		info, e := root.Lstat(part)
		if e != nil || !info.IsDir() || info.Mode()&0022 != 0 {
			root.Close()
			if e != nil {
				return nil, e
			}
			return nil, invalidConfig
		}
		next, e := root.OpenRoot(part)
		root.Close()
		if e != nil {
			return nil, e
		}
		root = next
		if create && info.Mode().Perm() != 0755 {
			if err = root.Chmod(".", 0755); err != nil {
				root.Close()
				return nil, err
			}
		}
	}
	return root, nil
}

func writeChallenge(state string, id uuid.UUID, token, body string) error {
	if !validChallenge(token, body) {
		return invalidConfig
	}
	dir, err := challengeDir(state, id, true)
	if err != nil {
		return err
	}
	defer dir.Close()
	if info, e := dir.Lstat(token); e == nil && !info.Mode().IsRegular() || e != nil && !os.IsNotExist(e) {
		return invalidConfig
	}
	tmp := ".spug-" + uuid.NewString()
	f, err := dir.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer dir.Remove(tmp)
	if _, err = f.WriteString(body); err == nil {
		err = f.Chmod(0644)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	// The file's mtime is the durable TTL timestamp, published with the body.
	return dir.Rename(tmp, token)
}

func removeChallenge(state string, id uuid.UUID, token string) error {
	if !challengeToken.MatchString(token) {
		return invalidConfig
	}
	dir, err := challengeDir(state, id, false)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	defer dir.Close()
	info, err := dir.Lstat(token)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || !info.Mode().IsRegular() {
		return invalidConfig
	}
	return dir.Remove(token)
}

func cleanChallenges(state string, now time.Time) error {
	base := challengeBase(state)
	info, err := os.Lstat(base)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || !info.IsDir() {
		return invalidConfig
	}
	entries, err := os.ReadDir(base)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		id, e := uuid.Parse(entry.Name())
		if e != nil || !entry.IsDir() || id.String() != entry.Name() {
			continue
		}
		dir, e := challengeDir(state, id, false)
		if os.IsNotExist(e) {
			continue
		}
		if e != nil {
			return e
		}
		files, e := fs.ReadDir(dir.FS(), ".")
		if e != nil {
			dir.Close()
			return e
		}
		for _, file := range files {
			if !challengeToken.MatchString(file.Name()) && !strings.HasPrefix(file.Name(), ".spug-") {
				continue
			}
			fi, e := dir.Lstat(file.Name())
			if e == nil && fi.Mode().IsRegular() && !fi.ModTime().Add(challengeTTL).After(now) {
				if e = dir.Remove(file.Name()); e != nil && !os.IsNotExist(e) {
					dir.Close()
					return e
				}
			}
		}
		dir.Close()
	}
	return nil
}
