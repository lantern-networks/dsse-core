package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/lantern-networks/dsse-core/edgeplane"
	"github.com/lantern-networks/dsse-core/model"
	"github.com/lantern-networks/dsse-core/policy"
	"github.com/lantern-networks/dsse-core/tenantrestriction"
)

// restrictionUsableIn asks the store whether an organization has registered the accounts a rule would restrict to.
func restrictionUsableIn(store policy.RuntimeStore) func(tenant, provider string) bool {
	managed := managedTenantRestrictionStoreOrNil(store)
	if managed == nil {
		return nil
	}
	return func(tenant, provider string) bool {
		return managed.RefreshTenantRestrictions() == nil && managed.TenantRestrictionUsable(tenant, provider)
	}
}

// refuseUseWithoutSignIn denies ChatGPT to people who have not signed in, when the matched rule restricts it to the
// organization's accounts. The service does not apply the restriction to them: it serves them under /backend-anon/ and
// leaves that to be blocked apart. The pages themselves still open, so that a person can sign in.
func refuseUseWithoutSignIn(dec *model.AccessDecision, target *url.URL) {
	restricted, _ := dec.Metadata["swg_tenant_restriction_by_rule"].([]string)
	if target == nil || !slices.Contains(restricted, "openai_chatgpt") || !usedWithoutSignIn(target) || dec.Decision == "deny" {
		return
	}
	host := strings.ToLower(strings.TrimSuffix(target.Hostname(), "."))
	if host != "chatgpt.com" && host != "chat.openai.com" && !strings.HasSuffix(host, ".chatgpt.com") {
		return
	}
	dec.Decision = "deny"
	dec.Reason = stringPtr("The rule restricts this service to the organization's accounts, and this request uses it without signing in.")
	dec.ReasonCodes = append(slices.Clone(dec.ReasonCodes), "service_used_without_sign_in")
}

func usedWithoutSignIn(target *url.URL) bool {
	return strings.Contains(strings.ToLower(target.Path), "backend-anon")
}

// nameCompanyAccount restricts one request to the organization's accounts at Anthropic Claude or ChatGPT, when its rule
// treats the company account apart and the request itself says that it is for one. A request that names another account,
// or none, is left as it is, so that a personal account stays usable under DLP. What the device says is not believed: the
// restriction is what makes the service refuse the request when it does not come from that account.
func nameCompanyAccount(dec model.AccessDecision, r *http.Request, target *url.URL, values map[string]string) bool {
	if !asksForCompanyAccount(dec) || target == nil || !strings.EqualFold(target.Scheme, "https") || !edgeSWGHTTPEgressDLPMethod(r.Method) || usedWithoutSignIn(target) {
		return false
	}
	host := strings.ToLower(strings.TrimSuffix(target.Hostname(), "."))
	for id, named := range map[string]func(*http.Request, *url.URL) []string{"anthropic_claude": claudeOrganizationsNamed, "openai_chatgpt": chatGPTAccountsNamed} {
		p, _ := tenantrestriction.Lookup(id)
		if !slices.ContainsFunc(p.Hosts, func(pattern string) bool { return hostMatches(pattern, host) }) {
			continue
		}
		registered := values[tenantrestriction.Ref(dec.TenantID, id)]
		accounts := named(r, target)
		if registered == "" || len(accounts) == 0 {
			return false
		}
		for _, a := range accounts {
			if !slices.ContainsFunc(strings.Split(registered, ","), func(v string) bool { return strings.EqualFold(v, a) }) {
				return false
			}
		}
		r.Header.Set(p.Header, registered)
		return true
	}
	return false
}

func hostMatches(pattern, host string) bool {
	if suffix, ok := strings.CutPrefix(pattern, "*"); ok {
		return strings.HasSuffix(host, suffix)
	}
	return host == pattern
}

// claudeOrganizationsNamed reads the organization a request is for: a header on messages, and the path on uploads
// (/api/<organization>/upload) and on the rest of the API (/api/organizations/<organization>/...).
func claudeOrganizationsNamed(r *http.Request, target *url.URL) []string {
	named := headerValues(r, "x-organization-uuid")
	if path := strings.Split(strings.TrimPrefix(target.Path, "/"), "/"); len(path) > 2 && path[0] == "api" {
		id := path[1]
		if id == "organizations" {
			id = path[2]
		}
		if tenantrestriction.IsGUID(id) {
			named = append(named, id)
		}
	}
	return named
}

func chatGPTAccountsNamed(r *http.Request, _ *url.URL) []string {
	return headerValues(r, "chatgpt-account-id")
}

func headerValues(r *http.Request, name string) (out []string) {
	for _, v := range r.Header.Values(name) {
		out = append(out, strings.TrimSpace(v))
	}
	return out
}

// companyUploads remembers where ChatGPT told a device to put a file of the company account. ChatGPT takes a file at an
// address of its own (oaiusercontent.com), and the upload there names no account; the answer that gave out the address did
// belong to one. The memory is this Edge's: an upload that arrives at another Edge is inspected as any other.
//
// restart-durability: ephemeral — after a restart, a file whose address was given out before it is inspected as any other.
// populated-by: side_effect — relaying ChatGPT's answer to the company account; without it, DLP acts as the policy says.
type companyUploads struct {
	mu    sync.Mutex
	until map[[sha256.Size]byte]time.Time
}

const (
	// An address is good for the upload that follows it, not for the rest of the day.
	companyUploadLife = time.Hour
	// The answer is a short JSON object. A longer one is relayed and not read.
	companyUploadAnswerBytes = 64 << 10
)

// companyUploadKey holds the accounts registered at the time as well: once the registration changes, no address given out
// under the earlier one counts.
func companyUploadKey(tenant, registered, device string, u *url.URL) [sha256.Size]byte {
	return sha256.Sum256([]byte(tenant + "\x00" + registered + "\x00" + device + "\x00" + strings.ToLower(u.Host) + "\x00" + u.EscapedPath() + "\x00" + u.RawQuery))
}

func isChatGPTFileHost(u *url.URL) bool {
	return u != nil && u.Scheme == "https" && u.User == nil && hostMatches("*.oaiusercontent.com", strings.ToLower(u.Host))
}

func (c *companyUploads) remember(tenant, registered, device, address string, now time.Time) {
	u, err := url.Parse(address)
	if err != nil || !isChatGPTFileHost(u) || device == "" || registered == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.until == nil {
		c.until = map[[sha256.Size]byte]time.Time{}
	}
	maps.DeleteFunc(c.until, func(_ [sha256.Size]byte, end time.Time) bool { return !now.Before(end) })
	c.until[companyUploadKey(tenant, registered, device, u)] = now.Add(companyUploadLife)
}

func (c *companyUploads) known(tenant, registered, device string, u *url.URL, now time.Time) bool {
	if c == nil || device == "" || registered == "" || !isChatGPTFileHost(u) {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	end, ok := c.until[companyUploadKey(tenant, registered, device, u)]
	return ok && now.Before(end)
}

// learn reads the address out of ChatGPT's answer to a request that went to the company account, before the device can
// use it. The answer is relayed as it came.
func (c *companyUploads) learn(dec model.AccessDecision, registered, device, method string, target *url.URL, resp *http.Response) {
	if c == nil || !dlpRecordsOnly(dec) || device == "" || resp.StatusCode != http.StatusOK || method != http.MethodPost ||
		!strings.EqualFold(target.Hostname(), "chatgpt.com") || strings.TrimSuffix(target.Path, "/") != "/backend-api/files" {
		return
	}
	read, err := io.ReadAll(io.LimitReader(resp.Body, companyUploadAnswerBytes+1))
	rest := io.Reader(resp.Body)
	if err != nil {
		rest = failedReader{err}
	}
	resp.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(read), rest), resp.Body}
	if err != nil || len(read) > companyUploadAnswerBytes {
		return
	}
	var codings []string
	for _, v := range strings.Split(strings.Join(resp.Header.Values("Content-Encoding"), ","), ",") {
		if v = strings.ToLower(strings.TrimSpace(v)); v != "" && v != "identity" {
			codings = append(codings, v)
		}
	}
	plain, release, err := edgeplane.RequestContentDecoder(codings, bytes.NewReader(read))
	defer release()
	if err != nil {
		return
	}
	var answer struct {
		UploadURL string `json:"upload_url"`
	}
	if json.NewDecoder(io.LimitReader(plain, companyUploadAnswerBytes)).Decode(&answer) == nil {
		c.remember(dec.TenantID, registered, device, answer.UploadURL, time.Now())
	}
}

type failedReader struct{ err error }

func (f failedReader) Read([]byte) (int, error) { return 0, f.err }

// goesToCompanyAccount reports whether the Edge itself knows that this request can only reach the organization's own
// account at the service. Nothing the device sent counts by itself: not an account it names, not a header it carries.
//
//   - Anthropic Claude and ChatGPT refuse any other account on a request that carries the restriction, so a request the Edge put
//     it on counts (restricted). ChatGPT does not apply it to people who have not signed in, whose requests go under
//     /backend-anon/.
//   - Microsoft checks its restriction at sign-in only. A request counts when it goes to the SharePoint or OneDrive
//     host of the organization itself.
//   - Google applies its restriction per request, but serves some of its services without a sign-in, so nothing counts.
//
// Over plain HTTP nothing counts either: anyone on the way can read the upload, and nothing proves who answers.
func goesToCompanyAccount(dec model.AccessDecision, restricted bool, target *url.URL, values map[string]string) bool {
	if target == nil || !strings.EqualFold(target.Scheme, "https") {
		return false
	}
	host := strings.ToLower(strings.TrimSuffix(target.Hostname(), "."))
	if restricted {
		for _, id := range []string{"anthropic_claude", "openai_chatgpt"} {
			p, _ := tenantrestriction.Lookup(id)
			if slices.ContainsFunc(p.Hosts, func(pattern string) bool { return hostMatches(pattern, host) }) {
				return !usedWithoutSignIn(target) || id == "anthropic_claude"
			}
		}
	}
	return slices.Contains(tenantrestriction.CompanySharePointHosts(values[tenantrestriction.Ref(dec.TenantID, "microsoft_365")]), host)
}

func asksForCompanyAccount(dec model.AccessDecision) bool {
	return slices.ContainsFunc(dec.Actions, func(a model.DecisionAction) bool {
		return a.Type == "dlp_inspect" && a.Metadata["company_account_record_only"] == true
	})
}

// recordOnlyForCompanyAccount turns the rule's choice "only record on the company account" into what DLP reads, on a
// request that goes there. The decision is shared, so its actions are copied and not changed.
func recordOnlyForCompanyAccount(dec *model.AccessDecision) {
	for i, a := range dec.Actions {
		if a.Type != "dlp_inspect" || a.Metadata["company_account_record_only"] != true {
			continue
		}
		metadata := maps.Clone(a.Metadata)
		metadata["record_only"] = true
		dec.Actions = slices.Clone(dec.Actions)
		dec.Actions[i].Metadata = metadata
		return
	}
}
