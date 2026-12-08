package main

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// Every file oneClick rewrites (the deliverables, the resume checkpoint,
// state/*.json, the stats) is written to a temporary file next to it and
// then renamed over the old one. A run that is killed, loses power or
// runs out of disk in the middle of a write leaves the previous complete
// version of the file, never a truncated one.

// writeFileAtomic replaces path with data.
func writeFileAtomic(path string, data []byte) error {
	return writeAtomic(path, func(w io.Writer) error {
		_, err := w.Write(data)
		return err
	})
}

// writeAtomic replaces path with what fill writes.
func writeAtomic(path string, fill func(w io.Writer) error) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	bw := bufio.NewWriterSize(tmp, 256<<10)
	err = fill(bw)
	if err == nil {
		err = bw.Flush()
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(tmpName, 0o644)
	}
	if err == nil {
		err = renameRetry(tmpName, path)
	}
	if err != nil {
		_ = os.Remove(tmpName)
	}
	return err
}

// renameRetry renames from over to. On Windows a file that something else
// has open (a sync client such as OneDrive, an antivirus scan, an editor
// showing it) cannot be replaced for a moment, so the rename is retried
// before giving up -- for up to a minute: a scanner can hold a file of
// hundreds of MB (urls.txt) that long.
func renameRetry(from, to string) error {
	err := os.Rename(from, to)
	if err == nil || runtime.GOOS != "windows" {
		return err
	}
	return retryFor(renameRetryFor, func() error { return os.Rename(from, to) })
}

// renameRetryFor is how long renameRetry keeps trying on Windows.
const renameRetryFor = time.Minute

// retryFor calls try until it succeeds or d has passed, waiting a little
// longer after each failure (100ms, doubling, at most 2s). It returns the
// last error.
func retryFor(d time.Duration, try func() error) error {
	deadline := time.Now().Add(d)
	wait := 100 * time.Millisecond
	for {
		time.Sleep(wait)
		err := try()
		if err == nil || time.Now().After(deadline) {
			return err
		}
		wait = min(wait*2, 2*time.Second)
	}
}

// inSyncedFolder reports whether dir is inside a folder a cloud sync
// client watches (OneDrive, Dropbox, Google Drive, iCloud). Those clients
// lock files while uploading them, and a recon run rewrites large files
// (urls.txt can be hundreds of MB) many times.
func inSyncedFolder(dir string) string {
	for _, part := range strings.Split(filepath.ToSlash(dir), "/") {
		lower := strings.ToLower(part)
		for _, name := range []string{"onedrive", "dropbox", "google drive", "googledrive", "icloud drive", "iclouddrive"} {
			if lower == name || strings.HasPrefix(lower, name+" ") || strings.HasPrefix(lower, name+"-") {
				return part
			}
		}
	}
	return ""
}
