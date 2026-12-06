package apidisc

import (
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
)

const (
	typenameQuery      = `{"query":"{__typename}"}`
	introspectionQuery = `{"query":"{__schema{queryType{name} types{name}}}"}`
)

// gqlProblemRe matches the error messages a GraphQL server gives for a
// query it could not parse, validate or accept.
var gqlProblemRe = regexp.MustCompile(`(?i)query|syntax|parse|graphql|__typename|must provide`)

var gqlBuiltinTypes = map[string]bool{"String": true, "Int": true, "Float": true, "Boolean": true, "ID": true}

type gqlReply struct {
	Data   json.RawMessage `json:"data"`
	Errors []struct {
		Message    json.RawMessage `json:"message"`
		Locations  json.RawMessage `json:"locations"`
		Extensions struct {
			Code json.RawMessage `json:"code"`
		} `json:"extensions"`
	} `json:"errors"`
}

// graphqlAnswer decides whether body is the answer of a GraphQL endpoint to
// the {__typename} query. answered is true when the query was executed
// ("data" holds __typename); otherwise the evidence is a GraphQL-style
// "errors" array about the query. title describes what was seen.
func graphqlAnswer(body []byte) (ok, answered bool, title string) {
	var reply gqlReply
	if json.Unmarshal(body, &reply) != nil {
		return false, false, ""
	}
	var data map[string]json.RawMessage
	if json.Unmarshal(reply.Data, &data) == nil {
		if name := jsonString(data["__typename"]); name != "" {
			return true, true, "__typename: " + clip(name, 60)
		}
	}
	for _, e := range reply.Errors {
		msg := jsonString(e.Message)
		if msg == "" {
			continue
		}
		code := strings.ToUpper(jsonString(e.Extensions.Code))
		located := len(e.Locations) > 0 && string(e.Locations) != "null"
		if gqlProblemRe.MatchString(msg) || located || strings.Contains(code, "GRAPHQL") {
			return true, false, "error: " + clip(msg, 100)
		}
	}
	return false, false, ""
}

// introspectedTypes returns the type names of an introspection answer; ok
// is false when the schema was not returned. Built-in scalars and the
// introspection types themselves are left out of names.
func introspectedTypes(body []byte) (names []string, ok bool) {
	var reply struct {
		Data struct {
			Schema struct {
				Types []struct {
					Name string `json:"name"`
				} `json:"types"`
			} `json:"__schema"`
		} `json:"data"`
	}
	if json.Unmarshal(body, &reply) != nil || len(reply.Data.Schema.Types) == 0 {
		return nil, false
	}
	for _, t := range reply.Data.Schema.Types {
		if t.Name == "" || strings.HasPrefix(t.Name, "__") || gqlBuiltinTypes[t.Name] {
			continue
		}
		names = append(names, t.Name)
	}
	return names, true
}

// probeGraphQL POSTs {__typename} to target. An endpoint that answers is
// then asked a minimal introspection query.
func (s *scanner) probeGraphQL(target string) {
	if s.fetched["POST "+target] {
		return
	}
	s.fetched["POST "+target] = true
	r := s.fetch(http.MethodPost, target, typenameQuery)
	if r == nil {
		return
	}
	ok, answered, title := graphqlAnswer(r.body)
	if !ok || s.soft.matches(r, classification{kind: KindGraphQL, strong: true}) {
		return
	}

	// Does the server answer like this on any path? Asked once per base.
	if !s.gqlChecked {
		s.gqlChecked = true
		if rr := s.fetch(http.MethodPost, s.base+"/"+randomToken(14), typenameQuery); rr != nil {
			s.gqlCatchAll, _, _ = graphqlAnswer(rr.body)
		}
	}
	if s.gqlCatchAll && (!answered || s.gqlFound) {
		// Either an error format every POST gets (not GraphQL evidence), or
		// a GraphQL server on every path, already reported once.
		return
	}

	f := Finding{URL: r.url.String(), Kind: KindGraphQL, Status: r.status, Title: title}
	if ri := s.fetch(http.MethodPost, target, introspectionQuery); ri != nil {
		if names, ok := introspectedTypes(ri.body); ok {
			if len(names) > 10 {
				names = names[:10]
			}
			f.Kind, f.Status, f.Title = KindGraphQLIntrospection, ri.status, strings.Join(names, ", ")
		}
	}
	s.gqlFound = true
	s.add(f, nil)
}
