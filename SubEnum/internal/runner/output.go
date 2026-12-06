package runner

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"

	"github.com/cyinnove/logify"
)

// outputWriter keeps the -o file up to date while the run goes on. The file
// used to be written once, at the very end: a crash, a kill by the
// orchestrator's timeout or a failing step before that point threw away
// everything found so far.
type outputWriter struct {
	path string
	set  *domainSet

	mu sync.Mutex
	// written is the size of the set at the last successful write; -1
	// before the first one. The set only grows, so an unchanged size means
	// there is nothing new to write.
	written int
	// lastErr is the last checkpoint failure reported, so a full disk is
	// logged once rather than after every stage.
	lastErr string
}

func newOutputWriter(path string, set *domainSet) *outputWriter {
	return &outputWriter{path: path, set: set, written: -1}
}

// checkpoint writes everything found so far. It never fails the run: a
// write error is logged and the next checkpoint (or the final flush, whose
// error is returned) tries again.
func (w *outputWriter) checkpoint(stage string) {
	if w == nil || w.path == "" {
		return
	}
	if err := w.write(false); err != nil {
		w.mu.Lock()
		msg := Redact(err.Error())
		repeated := msg == w.lastErr
		w.lastErr = msg
		w.mu.Unlock()
		if !repeated {
			logify.Errorf("Could not save results to %s after %s (will retry at the next step): %s", w.path, stage, msg)
		}
	}
}

// flush writes the final result, even when nothing changed since the last
// checkpoint, and returns the error if that fails.
func (w *outputWriter) flush() error {
	if w == nil || w.path == "" {
		return nil
	}
	return w.write(true)
}

func (w *outputWriter) write(force bool) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	lines := w.set.Slice()
	if !force && len(lines) == w.written {
		return nil
	}
	if err := writeLinesAtomic(w.path, lines); err != nil {
		return err
	}
	w.written = len(lines)
	w.lastErr = ""
	return nil
}

// tmpCounter makes temp file names unique within the process.
var tmpCounter atomic.Uint64

// writeLinesAtomic replaces path with lines (one per line) atomically: the
// data goes to a temp file in the same directory, which is then renamed
// over path. A reader -- or a crash at any moment -- sees either the
// previous complete file or the new complete file, never a truncated one.
func writeLinesAtomic(path string, lines []string) error {
	target := path
	perm := os.FileMode(0)
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			// Renaming over a symlink would replace the link itself; write
			// to what it points at instead.
			resolved, err := filepath.EvalSymlinks(path)
			if err != nil {
				return writeLinesDirect(path, lines)
			}
			target = resolved
			if fi, err = os.Stat(target); err != nil {
				return writeLinesDirect(path, lines)
			}
		}
		if !fi.Mode().IsRegular() {
			// /dev/stdout, a FIFO, a device: there is nothing to rename
			// over, and replacing it with a regular file would be wrong.
			return writeLinesDirect(path, lines)
		}
		perm = fi.Mode().Perm()
	}

	dir := filepath.Dir(target)
	tmpName := filepath.Join(dir, fmt.Sprintf(".%s.tmp-%d-%d", filepath.Base(target), os.Getpid(), tmpCounter.Add(1)))
	// 0666 before umask, like os.Create: a new output file gets the same
	// permissions it always did.
	tmp, err := os.OpenFile(tmpName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o666)
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		if !ok {
			tmp.Close()
			os.Remove(tmpName)
		}
	}()

	if err := writeLines(tmp, lines); err != nil {
		return err
	}
	if perm != 0 {
		// Keep the permissions of the file being replaced.
		if err := tmp.Chmod(perm); err != nil {
			return err
		}
	}
	// Without the sync, a power loss shortly after the rename can leave an
	// empty file on some filesystems -- the opposite of the point.
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, target); err != nil {
		return err
	}
	ok = true
	return nil
}

// writeLinesDirect writes lines straight to path (no temp file).
func writeLinesDirect(path string, lines []string) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	if err := writeLines(f, lines); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func writeLines(f *os.File, lines []string) error {
	bw := bufio.NewWriter(f)
	for _, line := range lines {
		if _, err := bw.WriteString(line); err != nil {
			return err
		}
		if err := bw.WriteByte('\n'); err != nil {
			return err
		}
	}
	return bw.Flush()
}
