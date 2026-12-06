// Package registration looks up who registered a domain: registrar,
// registrant (when the registry publishes it), dates, name servers, contact
// e-mails and status. RDAP is asked first; raw whois on port 43 is the
// fallback for TLDs without RDAP or when the RDAP service is unreachable.
//
// Everything here talks to third parties (rdap.org and the registries, IANA
// and the whois servers), never to the target, so it does not go through
// netx.
package registration

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"
)

var (
	// RDAPURL is the RDAP bootstrap service; the domain is appended to it.
	// rdap.org redirects to the RDAP server of the registry in charge.
	RDAPURL = "https://rdap.org/domain/"

	// IANAWhois is the whois server asked which server is authoritative
	// for a TLD ("host" or "host:port").
	IANAWhois = "whois.iana.org"

	// DialWhois opens the connection for one whois query to server (a host
	// name, port 43 implied, or "host:port"). Tests replace it to redirect
	// the queries to local listeners.
	DialWhois = func(ctx context.Context, server string) (net.Conn, error) {
		if _, _, err := net.SplitHostPort(server); err != nil {
			server = net.JoinHostPort(server, "43")
		}
		d := net.Dialer{Timeout: stepTimeout / 2}
		return d.DialContext(ctx, "tcp", server)
	}
)

// ErrNotFound is wrapped by the error Lookup returns when the registry says
// the domain is not registered.
var ErrNotFound = errors.New("domain is not registered")

const (
	stepTimeout   = 15 * time.Second
	maxRDAPReply  = 4 << 20
	maxWhoisReply = 1 << 20
)

// Info is the registration data of a domain. Dates are kept in the form the
// source published them.
type Info struct {
	Domain      string   `json:"domain"`
	Registrar   string   `json:"registrar,omitempty"`
	Registrant  string   `json:"registrant,omitempty"` // organisation/name when published
	Created     string   `json:"created,omitempty"`
	Expires     string   `json:"expires,omitempty"`
	Updated     string   `json:"updated,omitempty"`
	NameServers []string `json:"name_servers,omitempty"`
	Emails      []string `json:"emails,omitempty"`
	Status      []string `json:"status,omitempty"`
	Source      string   `json:"source"` // rdap | whois
}

// Lines renders the data as human-readable "key: value" lines; empty fields
// are left out.
func (i Info) Lines() []string {
	var out []string
	add := func(key, value string) {
		if value != "" {
			out = append(out, key+": "+value)
		}
	}
	add("domain", i.Domain)
	add("registrar", i.Registrar)
	add("registrant", i.Registrant)
	add("created", i.Created)
	add("expires", i.Expires)
	add("updated", i.Updated)
	add("name servers", strings.Join(i.NameServers, ", "))
	add("emails", strings.Join(i.Emails, ", "))
	add("status", strings.Join(i.Status, ", "))
	add("source", i.Source)
	return out
}

// Lookup returns the registration data of domain, which must be the
// registrable domain ("example.co.uk", not "www.example.co.uk"; IDNs in
// punycode). RDAP is tried first, whois second. When both fail the returned
// Info only carries the domain; the error wraps ErrNotFound when the whois
// registry answered that the domain does not exist.
func Lookup(ctx context.Context, domain string) (Info, error) {
	d, err := cleanDomain(domain)
	if err != nil {
		return Info{}, err
	}
	info, rerr := lookupRDAP(ctx, d)
	if rerr == nil {
		return info, nil
	}
	if err := ctx.Err(); err != nil {
		return Info{Domain: d}, fmt.Errorf("registration: %s: %w", d, err)
	}
	info, werr := lookupWhois(ctx, d)
	if werr == nil {
		return info, nil
	}
	return Info{Domain: d}, fmt.Errorf("registration: %s: rdap: %v; whois: %w", d, rerr, werr)
}

var domainRe = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)+$`)

func cleanDomain(domain string) (string, error) {
	d := strings.ToLower(strings.TrimSpace(domain))
	d = strings.TrimSuffix(d, ".")
	if len(d) > 253 || !domainRe.MatchString(d) {
		return "", fmt.Errorf("registration: %q is not a domain name", domain)
	}
	return d, nil
}

// ---- RDAP ----

type rdapEntity struct {
	Roles    []string        `json:"roles"`
	VCard    json.RawMessage `json:"vcardArray"`
	Entities []rdapEntity    `json:"entities"`
}

type rdapDomain struct {
	ObjectClass string       `json:"objectClassName"`
	Entities    []rdapEntity `json:"entities"`
	Events      []struct {
		Action string `json:"eventAction"`
		Date   string `json:"eventDate"`
	} `json:"events"`
	Nameservers []struct {
		LDHName string `json:"ldhName"`
	} `json:"nameservers"`
	Status []string `json:"status"`
}

func lookupRDAP(ctx context.Context, domain string) (Info, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, RDAPURL+domain, nil)
	if err != nil {
		return Info{}, err
	}
	req.Header.Set("Accept", "application/rdap+json, application/json")
	client := &http.Client{Timeout: stepTimeout} // follows redirects (rdap.org -> registry)
	resp, err := client.Do(req)
	if err != nil {
		return Info{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRDAPReply))
	if err != nil {
		return Info{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return Info{}, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return parseRDAP(domain, body)
}

func parseRDAP(domain string, body []byte) (Info, error) {
	var doc rdapDomain
	if err := json.Unmarshal(body, &doc); err != nil {
		return Info{}, fmt.Errorf("invalid JSON: %w", err)
	}
	info := Info{Domain: domain, Source: "rdap"}
	var registrantName string
	var walk func(entities []rdapEntity, depth int)
	walk = func(entities []rdapEntity, depth int) {
		for _, e := range entities {
			card := parseVCard(e.VCard)
			for _, role := range e.Roles {
				switch strings.ToLower(role) {
				case "registrar":
					if info.Registrar == "" {
						info.Registrar = firstNonEmpty(card.fn, card.org)
					}
				case "registrant":
					if info.Registrant == "" && published(card.org) {
						info.Registrant = card.org
					}
					if registrantName == "" && published(card.fn) {
						registrantName = card.fn
					}
				}
			}
			for _, m := range card.emails {
				info.Emails = appendUnique(info.Emails, strings.ToLower(m))
			}
			if depth < 3 {
				walk(e.Entities, depth+1)
			}
		}
	}
	walk(doc.Entities, 0)
	if info.Registrant == "" {
		info.Registrant = registrantName
	}
	for _, ev := range doc.Events {
		date := strings.TrimSpace(ev.Date)
		switch strings.ToLower(strings.TrimSpace(ev.Action)) {
		case "registration":
			if info.Created == "" {
				info.Created = date
			}
		case "expiration":
			if info.Expires == "" {
				info.Expires = date
			}
		case "last changed":
			if info.Updated == "" {
				info.Updated = date
			}
		}
	}
	for _, ns := range doc.Nameservers {
		if h := cleanHost(ns.LDHName); h != "" {
			info.NameServers = appendUnique(info.NameServers, h)
		}
	}
	for _, s := range doc.Status {
		if s = strings.TrimSpace(s); s != "" {
			info.Status = appendUnique(info.Status, s)
		}
	}
	if info.Registrar == "" && info.Registrant == "" && info.Created == "" && info.Expires == "" &&
		len(info.NameServers) == 0 && len(info.Status) == 0 {
		return Info{}, errors.New("answer holds no registration data")
	}
	return info, nil
}

type vcard struct {
	fn, org string
	emails  []string
}

// parseVCard reads the jCard of an RDAP entity:
// ["vcard", [[name, params, type, value], ...]].
func parseVCard(raw json.RawMessage) vcard {
	var card vcard
	var outer []json.RawMessage
	if len(raw) == 0 || json.Unmarshal(raw, &outer) != nil || len(outer) < 2 {
		return card
	}
	var props [][]json.RawMessage
	if json.Unmarshal(outer[1], &props) != nil {
		return card
	}
	for _, p := range props {
		if len(p) < 4 {
			continue
		}
		var name string
		if json.Unmarshal(p[0], &name) != nil {
			continue
		}
		value := vcardText(p[3])
		if value == "" {
			continue
		}
		switch strings.ToLower(name) {
		case "fn":
			if card.fn == "" {
				card.fn = value
			}
		case "org":
			if card.org == "" {
				card.org = value
			}
		case "email":
			if strings.Contains(value, "@") {
				card.emails = append(card.emails, value)
			}
		}
	}
	return card
}

// vcardText returns a jCard value as text: a string, or the first non-empty
// string of a structured (array) value.
func vcardText(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return strings.TrimSpace(s)
	}
	var list []json.RawMessage
	if json.Unmarshal(raw, &list) == nil {
		for _, item := range list {
			if v := vcardText(item); v != "" {
				return v
			}
		}
	}
	return ""
}

// ---- whois ----

func lookupWhois(ctx context.Context, domain string) (Info, error) {
	tld := domain[strings.LastIndex(domain, ".")+1:]
	ianaReply, err := whoisQuery(ctx, IANAWhois, tld)
	if err != nil {
		return Info{}, fmt.Errorf("%s: %w", IANAWhois, err)
	}
	server := ""
	for _, key := range []string{"refer", "whois"} {
		if server = referral(ianaReply, key); server != "" {
			break
		}
	}
	if server == "" {
		return Info{}, fmt.Errorf("IANA lists no whois server for .%s", tld)
	}
	reply, err := whoisQuery(ctx, server, whoisQuestion(server, domain))
	if err != nil {
		return Info{}, fmt.Errorf("%s: %w", server, err)
	}
	info := parseWhois(reply)
	if whoisEmpty(info) {
		if notRegistered(reply) {
			return Info{}, fmt.Errorf("%s: %w", server, ErrNotFound)
		}
		return Info{}, fmt.Errorf("%s: answer holds no registration data", server)
	}
	// Thin registries only know the registrar; its own whois server has the
	// rest. One referral is followed, and a failure there costs nothing.
	if next := referral(reply, "registrar whois server"); next != "" && !strings.EqualFold(next, server) {
		if more, err := whoisQuery(ctx, next, whoisQuestion(next, domain)); err == nil {
			info = mergeWhois(info, parseWhois(more))
		}
	}
	info.Domain = domain
	info.Source = "whois"
	return info, nil
}

// whoisQuestion is the query line for domain on server; a few registries
// need more than the bare name.
func whoisQuestion(server, domain string) string {
	switch strings.ToLower(server) {
	case "whois.verisign-grs.com":
		return "domain " + domain
	case "whois.denic.de":
		return "-T dn,ace " + domain
	case "whois.jprs.jp":
		return domain + "/e"
	}
	return domain
}

func whoisQuery(ctx context.Context, server, query string) (string, error) {
	conn, err := DialWhois(ctx, server)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	deadline := time.Now().Add(stepTimeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)
	if _, err := io.WriteString(conn, query+"\r\n"); err != nil {
		return "", err
	}
	data, err := io.ReadAll(io.LimitReader(conn, maxWhoisReply))
	if err != nil && len(data) == 0 {
		if cerr := ctx.Err(); cerr != nil {
			return "", cerr
		}
		return "", err
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return "", errors.New("empty answer")
	}
	return string(data), nil
}

var (
	hostRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)
	// numericRe matches names whose last label is a number: IP addresses.
	numericRe = regexp.MustCompile(`(^|\.)[0-9]+$`)
)

// referral returns the whois server named by the first "key: value" line of
// reply with that key. Only a plain host name is accepted: the value comes
// from a remote server and decides where the next query goes.
func referral(reply, key string) string {
	for _, line := range strings.Split(reply, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok || normalizeKey(k) != key {
			continue
		}
		v = strings.ToLower(strings.TrimSpace(v))
		if i := strings.Index(v, "://"); i >= 0 {
			v = v[i+3:]
		}
		if i := strings.IndexAny(v, "/: \t"); i >= 0 {
			v = v[:i]
		}
		v = strings.TrimSuffix(v, ".")
		if hostRe.MatchString(v) && !numericRe.MatchString(v) {
			return v
		}
	}
	return ""
}

func normalizeKey(k string) string {
	return strings.Join(strings.Fields(strings.ToLower(k)), " ")
}

var whoisKeys = map[string]string{
	"registrar":            "registrar",
	"sponsoring registrar": "registrar",
	"registrar name":       "registrar",

	"registrant organization": "registrant-org",
	"registrant organisation": "registrant-org",
	"registrant org":          "registrant-org",
	"registrant":              "registrant-name",
	"registrant name":         "registrant-name",
	"registrant contact name": "registrant-name",

	"creation date":            "created",
	"created":                  "created",
	"created on":               "created",
	"created date":             "created",
	"registered on":            "created",
	"registered":               "created",
	"registration time":        "created",
	"registration date":        "created",
	"domain registration date": "created",

	"registry expiry date":                   "expires",
	"registrar registration expiration date": "expires",
	"expiration date":                        "expires",
	"expiry date":                            "expires",
	"expires":                                "expires",
	"expires on":                             "expires",
	"expire date":                            "expires",
	"expiration time":                        "expires",
	"domain expiration date":                 "expires",
	"paid-till":                              "expires",
	"renewal date":                           "expires",

	"updated date":             "updated",
	"last updated":             "updated",
	"last updated on":          "updated",
	"last modified":            "updated",
	"last update":              "updated",
	"last-update":              "updated",
	"modified":                 "updated",
	"changed":                  "updated",
	"domain last updated date": "updated",

	"name server":  "ns",
	"name servers": "ns",
	"nameserver":   "ns",
	"nameservers":  "ns",
	"nserver":      "ns",

	"domain status": "status",
	"status":        "status",
	"state":         "status",
}

var emailRe = regexp.MustCompile(`[a-zA-Z0-9][a-zA-Z0-9._%+-]*@[a-zA-Z0-9][a-zA-Z0-9.-]*\.[a-zA-Z]{2,}`)

// parseWhois reads the common "Key: value" fields of a whois answer. Keys
// whose value sits on the following indented lines (the Nominet layout) are
// handled for registrar, registrant and name servers.
func parseWhois(text string) Info {
	var info Info
	var registrantName string
	apply := func(field, value string) {
		value = strings.TrimSpace(value)
		if value == "" {
			return
		}
		switch field {
		case "registrar":
			if info.Registrar == "" {
				info.Registrar = value
			}
		case "registrant-org":
			if info.Registrant == "" && published(value) {
				info.Registrant = value
			}
		case "registrant-name":
			if registrantName == "" && published(value) {
				registrantName = value
			}
		case "created":
			if info.Created == "" {
				info.Created = value
			}
		case "expires":
			if info.Expires == "" {
				info.Expires = value
			}
		case "updated":
			if info.Updated == "" {
				info.Updated = value
			}
		case "ns":
			if h := cleanHost(strings.Fields(value)[0]); h != "" && strings.Contains(h, ".") {
				info.NameServers = appendUnique(info.NameServers, h)
			}
		case "status":
			// "clientTransferProhibited https://icann.org/epp#..." -> the code.
			if i := strings.Index(value, " http"); i > 0 {
				value = value[:i]
			}
			if i := strings.Index(value, " ("); i > 0 {
				value = value[:i]
			}
			info.Status = appendUnique(info.Status, strings.TrimSpace(value))
		}
	}

	// pending is the field whose value is expected on the following, deeper
	// indented lines.
	pending, pendingIndent := "", 0
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			pending = ""
			continue
		}
		if strings.HasPrefix(trimmed, ">>>") {
			break // what follows is the legal notice
		}
		if strings.HasPrefix(trimmed, "%") || strings.HasPrefix(trimmed, "#") {
			continue
		}
		for _, m := range emailRe.FindAllString(trimmed, -1) {
			info.Emails = appendUnique(info.Emails, strings.ToLower(m))
		}
		indent := len(line) - len(strings.TrimLeft(line, " \t"))
		key, value, hasKey := strings.Cut(trimmed, ":")
		value = strings.TrimSpace(value)
		field := whoisKeys[normalizeKey(key)]
		if pending != "" && indent > pendingIndent && (!hasKey || field == "") {
			switch {
			case pending == "ns":
				apply(pending, trimmed)
			case hasKey && value != "":
				// A sub-field of the block ("Name: ...", "URL: ...").
				switch normalizeKey(key) {
				case "name", "organisation", "organization", "company":
					apply(pending, value)
					pending = ""
				}
			default:
				apply(pending, trimmed)
				pending = ""
			}
			continue
		}
		pending = ""
		if !hasKey || field == "" {
			continue
		}
		if value == "" {
			pending, pendingIndent = field, indent
			continue
		}
		apply(field, value)
	}
	if info.Registrant == "" {
		info.Registrant = registrantName
	}
	return info
}

// mergeWhois completes the registry answer with the registrar's: the
// registrar knows the registrant, the registry is authoritative for the
// rest.
func mergeWhois(registry, registrar Info) Info {
	out := registry
	if registrar.Registrant != "" {
		out.Registrant = registrar.Registrant
	}
	out.Registrar = firstNonEmpty(out.Registrar, registrar.Registrar)
	out.Created = firstNonEmpty(out.Created, registrar.Created)
	out.Expires = firstNonEmpty(out.Expires, registrar.Expires)
	out.Updated = firstNonEmpty(out.Updated, registrar.Updated)
	for _, v := range registrar.NameServers {
		out.NameServers = appendUnique(out.NameServers, v)
	}
	for _, v := range registrar.Emails {
		out.Emails = appendUnique(out.Emails, v)
	}
	for _, v := range registrar.Status {
		out.Status = appendUnique(out.Status, v)
	}
	return out
}

func whoisEmpty(i Info) bool {
	return i.Registrar == "" && i.Registrant == "" && i.Created == "" && i.Expires == "" &&
		i.Updated == "" && len(i.NameServers) == 0
}

var notRegisteredMarks = []string{
	"no match", "not found", "no data found", "no entries found", "no object found",
	"no such domain", "nothing found", "does not exist", "is available for registration",
	"status: free", "status: available", "domain is available",
}

func notRegistered(reply string) bool {
	low := strings.ToLower(reply)
	for _, m := range notRegisteredMarks {
		if strings.Contains(low, m) {
			return true
		}
	}
	return false
}

var redactedMarks = []string{"redacted", "not disclosed", "withheld", "data protected", "gdpr", "masking", "non-public"}

// published reports whether a registrant value is actual data rather than a
// redaction placeholder.
func published(v string) bool {
	if v == "" {
		return false
	}
	low := strings.ToLower(v)
	for _, m := range redactedMarks {
		if strings.Contains(low, m) {
			return false
		}
	}
	return true
}

func cleanHost(h string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func appendUnique(list []string, v string) []string {
	for _, have := range list {
		if have == v {
			return list
		}
	}
	return append(list, v)
}
