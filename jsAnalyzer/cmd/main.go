package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/cyinnove/logify"
	"github.com/noureldinSAF/AutoHunting/jsAnalyzer/runner"
)

func main() {

	concurrency := flag.Int("c", 3, "Number of concurrent workers")
	inputFile := flag.String("i", "", "Input file with list of URLs (one per line): JS files (.js, .mjs, ...) and/or source maps (.map)")
	output := flag.String("o", "output.txt", "Output file for results (written while running, every 100 URLs or 60s; \"\" = stdout at the end)")
	subdomainsFlag := flag.Bool("subdomains", true, "Enumerate subdomains/domains")
	cloudFlag := flag.Bool("cloud", true, "Enumerate cloud buckets (S3/GCS/Azure)")
	endpointsFlag := flag.Bool("endpoints", true, "Enumerate endpoints/URLs")
	paramsFlag := flag.Bool("params", true, "Enumerate parameter names")
	npmFlag := flag.Bool("npm", true, "Enumerate npm/node_modules packages")
	secretsFlag := flag.Bool("secrets", true, "Find secrets (keys/tokens/etc)")
	timeout := flag.Int("timeout", 60, "Timeout in seconds for each HTTP request")

	onlyFlag := flag.String("only", "", "Comma-separated: subdomains,cloud,endpoints,params,npm,secrets (disables others)")

	archiveFlag := flag.Bool("archive", false, "When a URL is dead on the live site, analyze its latest Wayback Machine copy instead")
	sourceMapsFlag := flag.Bool("sourcemaps", false, "Fetch each file's source map and analyze the original sources in it")
	verifyFlag := flag.Bool("verify", false, "Check found tokens of supported types with one read-only identity call each (GitHub, GitLab, Slack, Stripe, SendGrid, DigitalOcean, npm, Telegram, Hugging Face)")
	patternsFlag := flag.String("patterns", "", "Extra secret signature file (YAML, same format as runner/patterns/regexes.yaml)")
	failedFlag := flag.String("failed", "", "Write the URLs that could not be analyzed to this file (\"permanent|transient<TAB>url<TAB>error\" per line, written with -o's schedule)")
	archiveMaxFlag := flag.Int("archive-max", 0, "With -archive: ask the archive at most this many times in this run (0 = no limit; it is asked at most once a second)")

	flag.Parse()

	opts := runner.AnalyzeOptions{
		Subdomains:   *subdomainsFlag,
		Cloud:        *cloudFlag,
		Endpoints:    *endpointsFlag,
		Params:       *paramsFlag,
		Npm:          *npmFlag,
		Secrets:      *secretsFlag,
		Timeout:      time.Duration(*timeout) * time.Second,
		Archive:      *archiveFlag,
		SourceMaps:   *sourceMapsFlag,
		Verify:       *verifyFlag,
		PatternsFile: *patternsFlag,
		Output:       *output,
		FailedOutput: *failedFlag,
		ArchiveMax:   *archiveMaxFlag,
	}
	logify.Infof("HTTP timeout: %s", opts.Timeout)

	if strings.TrimSpace(*onlyFlag) != "" {
		opts = opts.WithOnly(*onlyFlag) // changes the extractions only
	}

	if *inputFile == "" {
		fmt.Fprintln(os.Stderr, "Usage:", os.Args[0], "-i <file> [options]")
		flag.PrintDefaults()
		os.Exit(1)
	}

	urls, err := runner.ReadInputFromFile(*inputFile)
	if err != nil {
		logify.Errorf("Error reading input file %s: %v", *inputFile, err)
		os.Exit(1)
	}

	if len(urls) == 0 {
		fmt.Fprintln(os.Stderr, "Usage:", os.Args[0], "-i <file> [options]")
		flag.PrintDefaults()
		os.Exit(1)
	}

	scanner, err := runner.NewScanner(opts, *concurrency)
	if err != nil {
		logify.Errorf("%v", err)
		os.Exit(1)
	}

	logify.Infof("Scanning %d URLs with %d concurrent workers", len(urls), *concurrency)

	logify.Infof("Enabled: subdomains=%v cloud=%v endpoints=%v params=%v npm=%v secrets=%v archive=%v sourcemaps=%v verify=%v",
		opts.Subdomains, opts.Cloud, opts.Endpoints, opts.Params, opts.Npm, opts.Secrets,
		opts.Archive, opts.SourceMaps, opts.Verify)
	if opts.Secrets {
		logify.Infof("%s", scanner.Patterns().Summary())
	}

	// An interrupt stops the run; what is done so far is still written.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// The output file is written by the scanner: partial results while it
	// runs, the final results at the end.
	results, err := scanner.Scan(ctx, urls, *concurrency)
	interrupted := ctx.Err() != nil
	stop()

	var writeErr *runner.WriteError
	switch {
	case errors.As(err, &writeErr):
		logify.Errorf("Error writing results: %v", err)
		os.Exit(1)
	case err != nil:
		logify.Errorf("Error scanning URLs: %v", err)
	}

	if opts.SecretsOnly() {
		logify.Infof("Found %d distinct secret(s) across %d scanned URL(s)", len(runner.GroupSecretsByValue(results)), len(results))
	}

	if opts.Output == "" {
		data, err := runner.EncodeOutput(results, opts)
		if err != nil {
			logify.Errorf("Error encoding results: %v", err)
			os.Exit(1)
		}
		if _, err := os.Stdout.Write(data); err != nil {
			logify.Errorf("Error writing to stdout: %v", err)
			os.Exit(1)
		}
	} else {
		logify.Infof("Results written to %s", opts.Output)
	}

	if interrupted {
		logify.Errorf("Interrupted: %d of %d URL(s) were analyzed", len(results), len(urls))
		os.Exit(130)
	}
}
