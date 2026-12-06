package runner

type Options struct {
	Hosts []string
	// IPs holds the raw lines of the targets file (-ips / -targets):
	// "<target>[ <zone>[,<zone>...]]".
	IPs        []string
	Ports      []int
	OutputFile string
	HostsFile  string
	IPsFile    string
	Timeout    int
	// Concurrency is the number of requests in flight per target (and the
	// number of parallel DNS lookups when no targets are given).
	Concurrency int
	// TargetConcurrency is the number of targets scanned in parallel.
	TargetConcurrency int
	MaxTries          int
	Verbose           bool
	Silent            bool
	skipDNSResolve    bool
}
