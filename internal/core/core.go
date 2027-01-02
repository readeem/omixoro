// Package core is the boundary between the daemon and the proxy engine it
// hosts. The daemon owns settings, state and clients. A Core runs the
// configuration the daemon gives it.
package core

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"net"
	"net/netip"
	"reflect"
	"slices"

	"github.com/readeem/omixoro/internal/protocol"
)

// Config is everything a Core needs to run. The daemon builds it from its
// typed settings and the active subscription; a Core never reads settings of
// its own and never fetches anything.
type Config struct {
	Core                 protocol.CoreName // Empty uses mihomo.
	Mode                 protocol.Mode
	TUN                  bool
	TUNRedirect          bool
	Tailscale            bool
	TailnetProxy         bool
	OmixoroRulesDisabled bool
	// PrimaryGroup is the group global mode and Omixoro's own rules send
	// traffic through. Empty, or a name absent from the profile, means the
	// first visible select group, falling back to the first visible group.
	// If all groups are hidden, they remain eligible. The chosen group is
	// always visible for control.
	PrimaryGroup string
	// ActiveExit routes GLOBAL through the named exit instead of PrimaryGroup.
	ActiveExit string
	// Empty follows the global route. REJECT blocks DNS for an unavailable saved exit.
	DNSDestination string
	// TUNBypass is the address space TUN routes around.
	TUNBypass []netip.Prefix
	Profile   Profile
}

// Equal reports whether c and other configure a Core identically.
// Profile.Renames is ignored because a Core does not read it.
func (c Config) Equal(other Config) bool {
	return normalizeCore(c.Core) == normalizeCore(other.Core) &&
		c.Mode == other.Mode &&
		c.TUN == other.TUN &&
		c.TUNRedirect == other.TUNRedirect &&
		c.Tailscale == other.Tailscale &&
		c.TailnetProxy == other.TailnetProxy &&
		c.OmixoroRulesDisabled == other.OmixoroRulesDisabled &&
		c.PrimaryGroup == other.PrimaryGroup &&
		c.ActiveExit == other.ActiveExit &&
		c.DNSDestination == other.DNSDestination &&
		slices.Equal(c.TUNBypass, other.TUNBypass) &&
		c.Profile.equal(other.Profile)
}

func normalizeCore(name protocol.CoreName) protocol.CoreName {
	if name == "" {
		return protocol.CoreMihomo
	}
	return name
}

func (p Profile) equal(other Profile) bool {
	return slices.EqualFunc(p.Proxies, other.Proxies, func(a, b Proxy) bool {
		return a.Name == b.Name && a.Type == b.Type && maps.EqualFunc(a.Options, b.Options, reflect.DeepEqual)
	}) &&
		slices.EqualFunc(p.Groups, other.Groups, func(a, b Group) bool {
			return a.Name == b.Name && a.Type == b.Type && slices.Equal(a.Members, b.Members) && maps.EqualFunc(a.Options, b.Options, reflect.DeepEqual)
		}) &&
		maps.EqualFunc(p.SubRules, other.SubRules, func(a, b []Rule) bool {
			return slices.EqualFunc(a, b, ruleEqual)
		}) &&
		slices.EqualFunc(p.Rules, other.Rules, ruleEqual) &&
		slices.EqualFunc(p.RuleSets, other.RuleSets, func(a, b RuleSet) bool {
			return a.Name == b.Name && a.Behavior == b.Behavior && slices.Equal(a.Payload, b.Payload)
		})
}

func ruleEqual(a, b Rule) bool {
	return a.Type == b.Type && a.Value == b.Value && a.Target == b.Target &&
		a.Source == b.Source && slices.Equal(a.Params, b.Params)
}

// Clone returns a deep copy of c independent of subsequent caller mutations.
func (c Config) Clone() Config {
	c.TUNBypass = slices.Clone(c.TUNBypass)
	c.Profile = c.Profile.clone()
	return c
}

func (p Profile) clone() Profile {
	if p.Proxies != nil {
		proxies := make([]Proxy, len(p.Proxies))
		for i, px := range p.Proxies {
			px.Options = cloneMap(px.Options)
			proxies[i] = px
		}
		p.Proxies = proxies
	}
	if p.Groups != nil {
		groups := make([]Group, len(p.Groups))
		for i, g := range p.Groups {
			g.Members = slices.Clone(g.Members)
			g.Options = cloneMap(g.Options)
			groups[i] = g
		}
		p.Groups = groups
	}
	if p.SubRules != nil {
		subRules := make(map[string][]Rule, len(p.SubRules))
		for k, rules := range p.SubRules {
			subRules[k] = cloneRules(rules)
		}
		p.SubRules = subRules
	}
	p.Rules = cloneRules(p.Rules)
	if p.RuleSets != nil {
		sets := make([]RuleSet, len(p.RuleSets))
		for i, rs := range p.RuleSets {
			rs.Payload = slices.Clone(rs.Payload)
			sets[i] = rs
		}
		p.RuleSets = sets
	}
	p.Renames = maps.Clone(p.Renames)
	return p
}

func cloneRules(rules []Rule) []Rule {
	if rules == nil {
		return nil
	}
	out := make([]Rule, len(rules))
	for i, r := range rules {
		r.Params = slices.Clone(r.Params)
		out[i] = r
	}
	return out
}

func cloneMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = cloneValue(v)
	}
	return out
}

func cloneValue(v any) any {
	switch v := v.(type) {
	case map[string]any:
		return cloneMap(v)
	case []any:
		out := make([]any, len(v))
		for i, elem := range v {
			out[i] = cloneValue(elem)
		}
		return out
	case []string:
		return slices.Clone(v)
	default:
		return v
	}
}

// Profile is the content of the active subscription, already downloaded and
// allowlisted by the daemon. Proxy providers arrive expanded into Proxies,
// and rule providers as RuleSets.
type Profile struct {
	Proxies  []Proxy
	Groups   []Group
	SubRules map[string][]Rule
	Rules    []Rule
	RuleSets []RuleSet
	// Renames maps a config name the subscription used before to the name it
	// carries now, so owner settings that still name the old one reach it.
	// The daemon resolves them; a Core ignores it.
	Renames map[string]string
}

// Proxy is one outbound. Options holds its protocol fields under the names
// subscriptions use for them, for example "server", "port" or "uuid".
type Proxy struct {
	Name    string
	Type    string
	Options map[string]any
}

func (p Proxy) Label() string {
	if p.Type != "vless" {
		return ""
	}
	network, _ := p.Options["network"].(string)
	switch network {
	case "xhttp":
		return "XHTTP"
	case "ws":
		return "WebSocket"
	case "grpc":
		return "gRPC"
	}
	reality, _ := p.Options["reality-opts"].(map[string]any)
	if key, _ := reality["public-key"].(string); key != "" {
		return "REALITY"
	}
	return ""
}

// revisionKey keeps a revision from confirming a guessed credential.
var revisionKey = rand.Text()

// Revision changes whenever the proxy's type or options do, and never with
// its name alone. It is stable only within one process.
func (p Proxy) Revision() string {
	// Options are decoded YAML, which always encodes; json sorts map keys.
	content, _ := json.Marshal(struct {
		Type    string
		Options map[string]any
	}{p.Type, p.Options})
	mac := hmac.New(sha256.New, []byte(revisionKey))
	mac.Write(content)
	return hex.EncodeToString(mac.Sum(nil)[:8])
}

// Group picks among its Members, which name proxies or other groups.
// Options holds the type's own fields, for example "url", "interval" or
// "tolerance".
type Group struct {
	Name    string
	Type    string
	Members []string
	Options map[string]any
}

// PrimaryGroup returns the group whose selection is the current config.
// Visible groups take precedence unless want explicitly names a hidden one.
func PrimaryGroup(groups []Group, want string) string {
	var nonGlobal []Group
	for _, g := range groups {
		if g.Name != "GLOBAL" {
			nonGlobal = append(nonGlobal, g)
		}
	}
	if want != "" && slices.ContainsFunc(nonGlobal, func(g Group) bool { return g.Name == want }) {
		return want
	}
	visible := slices.DeleteFunc(slices.Clone(nonGlobal), func(g Group) bool {
		hidden, _ := g.Options["hidden"].(bool)
		return hidden
	})
	if len(visible) > 0 {
		nonGlobal = visible
	}
	for _, g := range nonGlobal {
		if g.Type == "select" {
			return g.Name
		}
	}
	if len(nonGlobal) > 0 {
		return nonGlobal[0].Name
	}
	return ""
}

// Rule matches traffic and sends it to Target, a group, a proxy, DIRECT or
// REJECT. Value is empty for MATCH. Params are trailing flags such as
// "no-resolve". Source is one of the protocol's rule sources, user or
// subscription; a Core adds the omixoro rules itself.
type Rule struct {
	Type   string
	Value  string
	Target string
	Params []string
	Source string
}

// RuleSet is a named list that RULE-SET rules match against. Behavior is
// "domain", "ipcidr" or "classical", and decides how each Payload line reads.
type RuleSet struct {
	Name     string
	Behavior string
	Payload  []string
}

var (
	// ErrInvalid marks a config rejected before runtime changes, rather than a
	// local failure to start its listeners or devices.
	ErrInvalid = errors.New("invalid proxy configuration")

	// ErrNotRunning is returned by calls that need a running core.
	ErrNotRunning = errors.New("the proxy is not running")

	// ErrNotFound is returned when a named group, proxy or connection does not
	// exist in the running config.
	ErrNotFound = errors.New("not found")

	// ErrStopped is wrapped by a failed Apply that could not put the previous
	// config back either, and left the engine stopped.
	ErrStopped = errors.New("the proxy stopped")
)

// MaxConnections bounds the connections one snapshot lists, so a busy
// machine's list still fits in one protocol message.
const MaxConnections = 1000

// Core runs one proxy engine in-process.
//
// Apply starts the engine on cfg, or reloads a running engine onto it. A
// failed Apply leaves the previous config running, or the engine stopped if
// it was; when the previous config cannot run again either, the engine
// stops and the error wraps ErrStopped. Stop is idempotent. Implementations
// must be safe for concurrent use.
type Core interface {
	Apply(ctx context.Context, cfg Config) error
	// Check reports why cfg would not run, without running it or changing
	// what runs. Geodata it needs must be in place, as for Apply.
	Check(ctx context.Context, cfg Config) error
	Stop(ctx context.Context) error

	// While stopped, Groups and Select use cfg without starting the engine.
	// While running, they use the live config. An empty stopped profile returns ErrNotRunning.
	Groups(ctx context.Context, cfg Config) ([]protocol.Group, error)
	Select(ctx context.Context, cfg Config, group, proxy string) error
	// TestDelay tests proxies of group, or all members other than except when
	// proxies is empty. It returns the latency or failure for every completed probe.
	TestDelay(ctx context.Context, group string, proxies []string, except string) (protocol.DelayResult, error)

	Rules(ctx context.Context) ([]protocol.Rule, error)

	// Connections lists the newest connections, at most MaxConnections of
	// them; Open and the totals count every one.
	Connections(ctx context.Context) (protocol.Connections, error)
	// ConnectionHistory also serves the most recent session after Stop.
	ConnectionHistory(ctx context.Context, args protocol.ConnectionHistoryArgs) (protocol.ConnectionHistory, error)
	// ClearConnectionLog drops closed and rejected records while live connections continue to count and can still be logged on close.
	ClearConnectionLog()
	// CloseConnections closes the given ids; ids that are already gone are
	// not an error. A nil slice closes every connection.
	CloseConnections(ctx context.Context, ids []string) error
	// Traffic is the throughput over the last second.
	Traffic(ctx context.Context) (protocol.Traffic, error)

	// DialContext opens a connection routed by the running config, as if a
	// local application had made it through the proxy.
	DialContext(ctx context.Context, network, address string) (net.Conn, error)

	// PrepareProbe resolves the route's server names before returning a single-use TCP dial.
	// The caller owns the preparation context through the end of the request.
	PrepareProbe(ctx context.Context, proxy, address string) (func(context.Context) (net.Conn, error), error)

	// DialDownload uses configured DNS and routing, with synchronous failure reporting.
	DialDownload(ctx context.Context, network, address string) (net.Conn, error)

	// ParseLinks reads a list of share links, plain or base64, into proxies
	// written the way a subscription's YAML writes them: "name", "type" and
	// the protocol's fields. They are remote content, still to be
	// allowlisted. It works whether or not the core runs.
	ParseLinks(data []byte) ([]map[string]any, error)

	// Geodata names the files the rules of p match against, with where each
	// is downloaded from. The daemon fetches the ones missing before an
	// Apply; the core never fetches them itself.
	Geodata(p Profile) []GeodataFile
	// InstallGeodata moves the file at path into place as f once it is
	// usable for the rules of p. The core reads a site list on its next
	// Apply, and a database it looks up while routing on its next start. A
	// broken database can end the process, and one without what the rules
	// match fails them, so either leaves what is in place.
	InstallGeodata(f GeodataFile, path string, p Profile) error
}

const (
	// Literal destinations keep the proxy from choosing the address family via DNS.
	TraceIPv4URL = "https://1.1.1.1/cdn-cgi/trace"
	TraceIPv6URL = "https://[2606:4700:4700::1111]/cdn-cgi/trace"
)

// GeodataFile is one geodata file a profile needs: Path is absolute, URL is
// HTTPS.
type GeodataFile struct {
	Path string
	URL  string
}
