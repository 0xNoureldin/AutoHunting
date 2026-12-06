package main

import (
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/cyinnove/logify"

	"github.com/zomaxsec/vhoster/internal/runner"
	"github.com/zomaxsec/vhoster/pkg/utils"
)

const usage = `Usage: vhoster -hosts <file> [-ips <file>] [options]

Without -ips/-targets, the hosts are grouped by the IP they resolve to.

With -ips/-targets, every candidate of -hosts is requested on each target it
belongs to (connection dialed to the target, Host header and TLS SNI set to
the candidate) and reported when the target answers it differently than a
random name of the same zone.

Targets file, one target per line (blank lines and # comments ignored):

  <target>[ <zone>[,<zone>...]]

  <target>  an IP, a hostname, ip:port, or a base URL scheme://ip:port
  <zone>    only candidates equal to or under one of the zones are tested
            against the target; without zones it gets every candidate

Output, with -output <base>:

  <base>.json          {"<target>": ["host", ...]}   discovered vhosts
  <base>_403.json      same shape, distinct 403s (only when there are any)
  <base>_details.json  [{"target","base","host","status","length","title","forbidden"}, ...]

Requests follow the toolkit's AUTOHUNTING_* environment policy (User-Agent,
extra headers, rate limit per target, proxy, exclusion list).

Options:
`

func main() {
	code, err := run(os.Args[1:])
	if err != nil {
		logify.Fatalf("Error: %v", err) // exits with status 1
	}
	os.Exit(code)
}

// run is the tool: it parses args and runs the scan. The exit status is 0
// whenever the scan ran, findings or not, and after -h; a usage or I/O
// error is returned as a non-nil error (exit status 1), and a bad flag as
// status 2 (the flag package has already reported it).
func run(args []string) (int, error) {
	opts := &runner.Options{}
	var ports string

	fs := flag.NewFlagSet("vhoster", flag.ContinueOnError)
	fs.StringVar(&opts.HostsFile, "hosts", "", "File of candidate hostnames, one per line (required)")
	fs.StringVar(&opts.IPsFile, "ips", "", "File of targets to test the hosts against, one \"<target>[ <zone>[,<zone>...]]\" per line (optional)")
	fs.StringVar(&opts.IPsFile, "targets", "", "Alias of -ips")
	fs.StringVar(&ports, "ports", "", "Ports to probe on a target given without one (80,443,300,8080)")
	fs.IntVar(&opts.Timeout, "timeout", 10, "Timeout in seconds")
	fs.IntVar(&opts.Concurrency, "concurrency", 2, "Concurrent requests per target")
	fs.IntVar(&opts.TargetConcurrency, "target-concurrency", 3, "Targets scanned in parallel")
	fs.BoolVar(&opts.Verbose, "verbose", false, "Verbose output")
	fs.BoolVar(&opts.Silent, "silent", false, "Silent output")
	fs.StringVar(&opts.OutputFile, "output", "", "Output file base name")
	fs.IntVar(&opts.MaxTries, "max-tries", 3, "Max number of times to try a DNS lookup")
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), usage)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0, nil
		}
		return 2, nil
	}
	// Must run after the flags are parsed: it used to run before, so it
	// always parsed the empty default and -ports was silently ignored.
	opts.Ports = utils.ParsePorts(ports)

	if opts.HostsFile == "" {
		return 1, errors.New("no hosts file specified, -hosts is required")
	}

	if err := runner.Run(opts); err != nil {
		return 1, err
	}
	return 0, nil
}
