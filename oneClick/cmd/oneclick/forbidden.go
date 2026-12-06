package main

import "sort"

// 403 detection.
//
// A 403 usually means "this exists and you're not allowed in" -- worth a
// closer look (path normalisation, method and header tricks, other ports).
// The list comes straight from the HTTP probe's results, so no host is
// requested a second time just to learn its status.
//
// Not every 403 is about the host, though: a WAF/CDN that blocks every
// request it doesn't like, or a wildcard DNS record that made unrelated
// names resolve to one default vhost, produces hundreds of identical 403
// pages. Those are separated out (403_generic.txt) rather than discarded:
// they are noise for manual review, but still a fact about the target.

// forbiddenHit is one service whose probe came back 403 Forbidden, with
// the response body length used to tell a distinct 403 from the generic
// one every blocked host gets.
type forbiddenHit struct {
	host   string
	length int64
}

// forbiddenNoiseMinSamples is the fewest 403 hits needed before any shared
// response shape is treated as generic. Below this there's too little data
// to tell "several gated hosts run the same software" from "everything is
// being blocked identically", so everything is reported.
const forbiddenNoiseMinSamples = 5

// forbiddenNoiseMajorityFraction is how much of all 403 hits one
// response-length bucket has to account for to be the generic response.
const forbiddenNoiseMajorityFraction = 0.5

// forbiddenLengthTolerance groups 403 responses whose body length is within
// this many bytes of each other, absorbing per-request variance (a
// timestamp, a request ID) in an otherwise identical block page.
const forbiddenLengthTolerance = 64

// splitGenericForbidden separates hits into the distinct ones and those in
// the single length bucket that accounts for at least
// forbiddenNoiseMajorityFraction of all hits (once there are at least
// forbiddenNoiseMinSamples of them).
func splitGenericForbidden(hits []forbiddenHit) (distinct, generic []string) {
	all := func() []string {
		out := make([]string, len(hits))
		for i, h := range hits {
			out[i] = h.host
		}
		return out
	}
	if len(hits) < forbiddenNoiseMinSamples {
		return all(), nil
	}
	const bucketWidth = forbiddenLengthTolerance + 1
	bucketOf := func(h forbiddenHit) int64 { return h.length / bucketWidth }
	counts := map[int64]int{}
	for _, h := range hits {
		counts[bucketOf(h)]++
	}
	var majorityBucket int64
	majorityCount := 0
	for b, c := range counts {
		if c > majorityCount || c == majorityCount && b < majorityBucket {
			majorityBucket, majorityCount = b, c
		}
	}
	if float64(majorityCount) < forbiddenNoiseMajorityFraction*float64(len(hits)) {
		return all(), nil
	}
	for _, h := range hits {
		if bucketOf(h) == majorityBucket {
			generic = append(generic, h.host)
		} else {
			distinct = append(distinct, h.host)
		}
	}
	return distinct, generic
}

// filterGenericForbidden returns only the distinct hits.
func filterGenericForbidden(hits []forbiddenHit) []string {
	distinct, _ := splitGenericForbidden(hits)
	return distinct
}

// forbiddenFromProbe picks the 403 responses out of the probe results and
// returns their base URLs: the distinct ones and the generic ones.
func forbiddenFromProbe(res []probeResult) (distinct, generic []string) {
	var hits []forbiddenHit
	for _, r := range res {
		if r.Status == 403 {
			hits = append(hits, forbiddenHit{host: r.URL, length: int64(r.ContentLength)})
		}
	}
	distinct, generic = splitGenericForbidden(hits)
	sort.Strings(distinct)
	sort.Strings(generic)
	return distinct, generic
}
