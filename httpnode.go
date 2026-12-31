package vayu

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/oarkflow/vayu/json"
)

// Enhanced HTTP request node: auth types + pagination.
// Config:
//   url, method, headers {k:v}, body (template), to
//   allowPrivateAddresses: true (explicit opt-in for trusted internal targets)
//   auth: {type: "bearer"|"basic"|"apiKey"|"digest", token, username,
//          password, header, value}
//   pagination: {nextField: "next", itemsField: "items", maxPages: 10}
//     Follows next-URL field in JSON responses, concatenating items.

func (a *App) httpRequestNode(n NodeDef) Handler {
	cfg := n.Config
	getStr := func(k string) string { s, _ := cfg[k].(string); return s }
	return func(c Ctx) error {
		cc := c.(*ctx)
		url := getStr("url")
		if strings.Contains(url, "{{") {
			rendered, err := RenderTemplateString(cc, url)
			if err != nil {
				return err
			}
			url = rendered
		}
		method := getStr("method")
		if method == "" {
			method = "GET"
		}
		headers := map[string]string{}
		if raw, ok := cfg["headers"].(map[string]any); ok {
			for k, v := range raw {
				headers[k] = fmt.Sprint(v)
			}
		}
		if n.Credential != "" {
			// Fail closed: a named credential that cannot be
			// resolved must not silently become an unauthenticated
			// call (grant check already ran in nodeHandler).
			secret, err := a.GetCredential(n.Credential)
			if err != nil {
				return fmt.Errorf("vayu: credential %q: %w", n.Credential, err)
			}
			headers["Authorization"] = "Bearer " + secret
		}
		if err := a.authorizeNodeEgress(n, url); err != nil {
			return err
		}
		if auth, ok := cfg["auth"].(map[string]any); ok {
			applyAuth := func() {
				switch auth["type"] {
				case "bearer":
					headers["Authorization"] = "Bearer " + fmt.Sprint(auth["token"])
				case "basic":
					cred := fmt.Sprint(auth["username"]) + ":" + fmt.Sprint(auth["password"])
					headers["Authorization"] = "Basic " + base64.StdEncoding.EncodeToString([]byte(cred))
				case "apiKey":
					header := fmt.Sprint(auth["header"])
					if header == "" || header == "<nil>" {
						header = "X-API-Key"
					}
					headers[header] = fmt.Sprint(auth["value"])
				}
			}
			applyAuth()
		}
		var body []byte
		if b := getStr("body"); b != "" {
			if strings.Contains(b, "{{") {
				rendered, err := RenderTemplateString(cc, b)
				if err != nil {
					return err
				}
				b = rendered
			}
			body = []byte(b)
		}
		to := getStr("to")
		pagination, hasPagination := cfg["pagination"].(map[string]any)
		if !hasPagination {
			status, respBody, err := a.httpCallWithDigest(cc, n, method, url, headers, body)
			if err != nil {
				return err
			}
			cc.setOutput(n.Name, Map{"status": status, "body": string(respBody)})
			if to != "" {
				var parsed any
				if json.Unmarshal(respBody, &parsed) == nil {
					c.Var(to, parsed)
				} else {
					c.Var(to, string(respBody))
				}
			}
			return nil
		}
		// Pagination: follow nextField URL, concat itemsField arrays.
		nextField, _ := pagination["nextField"].(string)
		if nextField == "" {
			nextField = "next"
		}
		itemsField, _ := pagination["itemsField"].(string)
		if itemsField == "" {
			itemsField = "items"
		}
		maxPages := 10
		if v, ok := pagination["maxPages"].(float64); ok && v > 0 {
			maxPages = int(v)
		}
		var allItems []any
		nextURL := url
		pages := 0
		for nextURL != "" && pages < maxPages {
			// Credential origin-binding: the next URL is
			// server-controlled; credentials bound to the first
			// origin are stripped when it changes, and the egress
			// grant is re-checked per hop.
			if err := a.authorizeNodeEgress(n, nextURL); err != nil {
				return err
			}
			pageHeaders := StripCredentialsForOrigin(headers, url, nextURL)
			status, respBody, err := a.httpCallWithDigest(cc, n, method, nextURL, pageHeaders, body)
			if err != nil {
				return err
			}
			if status >= 400 {
				return fmt.Errorf("vayu: http node page %d status %d", pages, status)
			}
			var parsed map[string]any
			if err := json.Unmarshal(respBody, &parsed); err != nil {
				return err
			}
			if items, ok := parsed[itemsField].([]any); ok {
				allItems = append(allItems, items...)
			}
			nextURL, _ = parsed[nextField].(string)
			pages++
		}
		if to == "" {
			to = "items"
		}
		c.Var(to, allItems)
		cc.setOutput(n.Name, Map{"pages": pages, "count": len(allItems)})
		return nil
	}
}

// httpCallWithDigest handles HTTP Digest auth challenge-response.
func (a *App) httpCallWithDigest(c *ctx, n NodeDef, method, url string, headers map[string]string, body []byte) (int, []byte, error) {
	cfg := n.Config
	policy := a.nodeEgressPolicy(n)
	opts := HTTPCallOptions{Egress: &policy}
	auth, _ := cfg["auth"].(map[string]any)
	if auth == nil || auth["type"] != "digest" {
		return HTTPCallWithOptions(c.Context(), method, url, headers, body, opts)
	}
	// First request to get challenge (need response headers: use raw client).
	status, respBody, respHeaders, err := httpCallFullWithOptions(c.Context(), method, url, headers, body, opts)
	if err != nil || status != 401 {
		return status, respBody, err
	}
	challenge := respHeaders.Get("Www-Authenticate")
	params := parseDigestChallenge(challenge)
	username := fmt.Sprint(auth["username"])
	password := fmt.Sprint(auth["password"])
	uri := urlPath(url)
	ha1 := md5hex(username + ":" + params["realm"] + ":" + password)
	if strings.EqualFold(params["algorithm"], "SHA-256") {
		ha1 = sha256hex(username + ":" + params["realm"] + ":" + password)
	}
	ha2input := strings.ToUpper(method) + ":" + uri
	ha2 := md5hex(ha2input)
	if strings.EqualFold(params["algorithm"], "SHA-256") {
		ha2 = sha256hex(ha2input)
	}
	nc := "00000001"
	cnonce := randomHex(8)
	var response string
	if strings.Contains(params["qop"], "auth") {
		respInput := ha1 + ":" + params["nonce"] + ":" + nc + ":" + cnonce + ":auth:" + ha2
		if strings.EqualFold(params["algorithm"], "SHA-256") {
			response = sha256hex(respInput)
		} else {
			response = md5hex(respInput)
		}
	} else {
		respInput := ha1 + ":" + params["nonce"] + ":" + ha2
		if strings.EqualFold(params["algorithm"], "SHA-256") {
			response = sha256hex(respInput)
		} else {
			response = md5hex(respInput)
		}
	}
	authHeader := fmt.Sprintf(`Digest username="%s", realm="%s", nonce="%s", uri="%s", response="%s"`,
		username, params["realm"], params["nonce"], uri, response)
	if strings.Contains(params["qop"], "auth") {
		authHeader += fmt.Sprintf(`, qop=auth, nc=%s, cnonce="%s"`, nc, cnonce)
	}
	if params["opaque"] != "" {
		authHeader += fmt.Sprintf(`, opaque="%s"`, params["opaque"])
	}
	headers2 := map[string]string{}
	for k, v := range headers {
		headers2[k] = v
	}
	headers2["Authorization"] = authHeader
	return HTTPCallWithOptions(c.Context(), method, url, headers2, body, opts)
}

func parseDigestChallenge(s string) map[string]string {
	out := map[string]string{}
	s = strings.TrimSpace(strings.TrimPrefix(s, "Digest"))
	for _, part := range strings.Split(s, ",") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) == 2 {
			out[strings.ToLower(kv[0])] = strings.Trim(kv[1], `"`)
		}
	}
	return out
}

func urlPath(raw string) string {
	// Extract path+query for digest uri.
	rest := raw
	if i := strings.Index(rest, "://"); i >= 0 {
		rest = rest[i+3:]
		if j := strings.Index(rest, "/"); j >= 0 {
			return rest[j:]
		}
		return "/"
	}
	return rest
}

func md5hex(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

func sha256hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
