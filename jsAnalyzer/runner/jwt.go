package runner

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
)

const (
	patternJWT                = "JWT"
	patternSupabaseServiceJWT = "Supabase Service Role JWT"
	maxDetailsLen             = 400
)

// DecodeJWT decodes the header and payload of a compact JWT. ok is false
// when the token does not have three parts or when either part is not
// base64url-encoded JSON (an object).
func DecodeJWT(token string) (header, payload map[string]any, ok bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, nil, false
	}
	header, _, ok1 := decodeJWTPart(parts[0])
	payload, _, ok2 := decodeJWTPart(parts[1])
	if !ok1 || !ok2 {
		return nil, nil, false
	}
	return header, payload, true
}

func decodeJWTPart(part string) (map[string]any, []byte, bool) {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(part, "="))
	if err != nil {
		return nil, nil, false
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return nil, nil, false
	}
	return obj, raw, true
}

// inspectJWT is the JWT pattern's validator: a match whose header or
// payload does not decode is not a JWT and is dropped (three dot-separated
// base64url runs starting with "eyJ" also occur in other encoded data). A
// Supabase service_role token -- it bypasses row level security -- is
// reported under its own name. details holds the decoded header and
// payload.
func inspectJWT(token string) (name, details string, ok bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", "", false
	}
	_, rawHeader, ok1 := decodeJWTPart(parts[0])
	payload, rawPayload, ok2 := decodeJWTPart(parts[1])
	if !ok1 || !ok2 {
		return "", "", false
	}
	name = patternJWT
	if role, _ := payload["role"].(string); role == "service_role" {
		name = patternSupabaseServiceJWT
	}
	details = "header=" + compactJSON(rawHeader) + " payload=" + compactJSON(rawPayload)
	if len(details) > maxDetailsLen {
		details = strings.ToValidUTF8(details[:maxDetailsLen], "") + "..."
	}
	return name, details, true
}

func compactJSON(raw []byte) string {
	var b bytes.Buffer
	if err := json.Compact(&b, raw); err != nil {
		return string(raw)
	}
	return b.String()
}

// inspectDiscordToken: the first part of a Discord bot token is the
// base64 of the bot's numeric user id.
func inspectDiscordToken(token string) (name, details string, ok bool) {
	first, _, found := strings.Cut(token, ".")
	if !found {
		return "", "", false
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(first, "="))
	if err != nil {
		if raw, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(first, "=")); err != nil {
			return "", "", false
		}
	}
	if len(raw) < 17 || len(raw) > 20 {
		return "", "", false
	}
	for _, c := range raw {
		if c < '0' || c > '9' {
			return "", "", false
		}
	}
	return "", "", true
}
