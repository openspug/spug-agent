package agent

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
)

func directory(dir string) error {
	if err := os.MkdirAll(dir, 0750); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() {
		return errors.New("unsafe directory")
	}
	// Web workers may traverse the state root. Only root and the dedicated
	// service group can create entries, and root-owned snapshots are sticky.
	if dir == defaultStateDir && info.Mode().Perm() == 0771 && info.Mode()&os.ModeSticky != 0 {
		stat := info.Sys().(*syscall.Stat_t)
		gid, err := groupID("spug-agent")
		if err == nil && stat.Uid == 0 && int(stat.Gid) == gid {
			return nil
		}
	}
	if info.Mode()&0027 != 0 {
		return errors.New("unsafe directory")
	}
	return nil
}

// Serialize local administrators, CSR generation and daemon transactions.
func lockDir(dir string) (*os.File, error) {
	if err := directory(dir); err != nil {
		return nil, err
	}
	f, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func readFile(path string, private bool) ([]byte, error) {
	return readWithGroup(path, private, "")
}

func groupID(name string) (int, error) {
	g, err := user.LookupGroup(name)
	if err != nil {
		return -1, err
	}
	return strconv.Atoi(g.Gid)
}

func readWithGroup(path string, private bool, group string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err == nil && private && group != "" && info.Mode().Perm() == 0640 {
		gid, err := groupID(group)
		if err != nil || int(info.Sys().(*syscall.Stat_t).Gid) != gid {
			return nil, invalidConfig
		}
		private = false
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 || private && info.Mode()&0177 != 0 {
		return nil, errors.New("unsafe file or permissions")
	}
	return io.ReadAll(io.LimitReader(f, 1<<20))
}

func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

func save(path string, data []byte) error { return saveForGroup(path, data, -1) }
func saveForGroup(path string, data []byte, gid int) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".pending-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	mode := os.FileMode(0600)
	if gid >= 0 {
		err = f.Chown(-1, gid)
		mode = 0640
	}
	if name := filepath.Base(path); name == "fullchain.pem" || name == "cert.pem" {
		mode = 0644
	}
	if err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		_, err = f.Write(data)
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
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	return syncDir(dir)
}

func saveJSON(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return save(path, b)
}
func loadJSON(path string, v any) error {
	b, err := readFile(path, true)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}
