package runner

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"syscall"

	"github.com/noureldinSAF/AutoHunting/netx"
)

// Failure kinds (see FailureKind).
const (
	// FailPermanent: trying again will fail the same way -- the file is
	// gone (404, 410), refused (401, 403), not a script (an HTML page),
	// never archived, or its host does not exist.
	FailPermanent = "permanent"
	// FailTransient: it may work later -- a timeout, a reset connection,
	// a DNS server that did not answer, 429 or 5xx, or the archive was
	// paused or over its budget when the file needed it.
	FailTransient = "transient"
)

// failedURL is one URL that could not be analyzed.
type failedURL struct {
	URL  string
	Kind string
	Err  string
}

// fetchError is a file that failed on the live site and in the archive.
type fetchError struct {
	Live    error
	Archive error
}

func (e *fetchError) Error() string {
	return e.Live.Error() + "; " + e.Archive.Error()
}

func (e *fetchError) Unwrap() []error { return []error{e.Live, e.Archive} }

// FailureKind classifies why a URL could not be analyzed. A file that
// failed on the live site and in the archive is transient when either
// failure is.
func FailureKind(err error) string {
	var fe *fetchError
	if errors.As(err, &fe) {
		if failureKind(fe.Live) == FailTransient || failureKind(fe.Archive) == FailTransient {
			return FailTransient
		}
		return FailPermanent
	}
	return failureKind(err)
}

func failureKind(err error) string {
	switch {
	case err == nil:
		return FailPermanent
	case errors.Is(err, errArchivePaused), errors.Is(err, errArchiveBudget):
		return FailTransient
	case errors.Is(err, errHTML), errors.Is(err, netx.ErrExcluded):
		return FailPermanent
	case errors.Is(err, context.DeadlineExceeded):
		return FailTransient
	}
	var se *statusError
	if errors.As(err, &se) {
		if se.Code == http.StatusRequestTimeout || se.Code == http.StatusTooEarly || se.Code == http.StatusTooManyRequests || se.Code >= 500 {
			return FailTransient
		}
		return FailPermanent
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		if dnsErr.IsNotFound {
			return FailPermanent
		}
		return FailTransient
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return FailTransient
	}
	if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
		return FailTransient
	}
	return FailPermanent
}

// encodeFailed renders failures for AnalyzeOptions.FailedOutput.
func encodeFailed(failed []failedURL) []byte {
	var b strings.Builder
	clean := strings.NewReplacer("\t", " ", "\n", " ", "\r", " ")
	for _, f := range failed {
		b.WriteString(f.Kind)
		b.WriteByte('\t')
		b.WriteString(clean.Replace(f.URL))
		b.WriteByte('\t')
		b.WriteString(clean.Replace(f.Err))
		b.WriteByte('\n')
	}
	return []byte(b.String())
}
