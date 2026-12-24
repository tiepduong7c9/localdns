package sysdns

import (
	"os"
	"path/filepath"
)

// writeFileLike writes data to path atomically (temp file in the same
// directory, fsync, rename). If path exists, its mode and owner are kept;
// otherwise perm is used.
func writeFileLike(path string, data []byte, perm os.FileMode) error {
	var fi os.FileInfo
	if st, err := os.Stat(path); err == nil {
		perm = st.Mode().Perm()
		fi = st
	}
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".localdns-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp) // no-op after a successful rename
	if err := f.Chmod(perm); err != nil {
		f.Close()
		return err
	}
	if fi != nil {
		copyOwner(f, fi) // best effort: only root can chown, and only root needs to
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}
