// Package rpcproxy forwards JSON-RPC calls to a list of upstream nodes.
//
// It backs the --proxynodes flag: external eth/net/txpool calls are sent to a
// randomly chosen upstream (failing over to the others on transport errors), while
// stateful filter calls always go to the first upstream so that filter IDs remain
// valid across calls.
package rpcproxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/ioutil"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/quantumcoinproject/quantum-coin-go/log"
	"github.com/quantumcoinproject/quantum-coin-go/rpc"
)

const (
	// DefaultTimeout bounds a single upstream attempt.
	DefaultTimeout = 30 * time.Second

	// maxResponseSize caps an upstream response body (matches the default batch
	// response limit of the local server).
	maxResponseSize = 25 * 1000 * 1000
)

// DefaultNamespaces are the namespaces whose calls are forwarded. proofofstake
// holds read-only chain queries (consensus data, validators, staking, conversions).
var DefaultNamespaces = []string{"eth", "net", "txpool", "proofofstake"}

// localOnlyMethods use the local node's accounts and must never be sent upstream.
var localOnlyMethods = map[string]bool{
	"eth_accounts":        true,
	"eth_sign":            true,
	"eth_signTransaction": true,
	"eth_sendTransaction": true,
}

// stickyMethods keep state on the node that served them, so they always go to
// the first upstream.
var stickyMethods = map[string]bool{
	"eth_newFilter":                   true,
	"eth_newBlockFilter":              true,
	"eth_newPendingTransactionFilter": true,
	"eth_getFilterChanges":            true,
	"eth_getFilterLogs":               true,
	"eth_uninstallFilter":             true,
}

// LoadNodes reads a JSON array of upstream endpoints ("IP:port" or http(s) URLs)
// from path and returns them normalised to URLs.
func LoadNodes(path string) ([]string, error) {
	data, err := ioutil.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading proxy nodes file: %v", err)
	}
	return ParseNodes(data)
}

// ParseNodes parses a JSON array of upstream endpoints, see LoadNodes.
func ParseNodes(data []byte) ([]string, error) {
	var entries []string
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil, fmt.Errorf("proxy nodes must be a JSON array of \"IP:port\" strings: %v", err)
	}
	if len(entries) == 0 {
		return nil, errors.New("proxy nodes list is empty")
	}
	nodes := make([]string, 0, len(entries))
	for i, e := range entries {
		u, err := normalise(e)
		if err != nil {
			return nil, fmt.Errorf("proxy node #%d %q: %v", i, e, err)
		}
		nodes = append(nodes, u)
	}
	return nodes, nil
}

func normalise(entry string) (string, error) {
	entry = strings.TrimSpace(entry)
	if entry == "" {
		return "", errors.New("empty entry")
	}
	if !strings.Contains(entry, "://") {
		host, port, err := net.SplitHostPort(entry)
		if err != nil {
			return "", err
		}
		if host == "" || port == "" {
			return "", errors.New("expected IP:port")
		}
		entry = "http://" + entry
	}
	u, err := url.Parse(entry)
	if err != nil {
		return "", err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("unsupported scheme %q (only http and https)", u.Scheme)
	}
	if u.Host == "" {
		return "", errors.New("missing host")
	}
	return u.String(), nil
}

// Proxy forwards calls to upstream nodes.
type Proxy struct {
	nodes  []string
	client *http.Client

	randMu sync.Mutex
	rand   *rand.Rand
}

// New creates a proxy over the given upstream URLs. nodes must be non-empty.
func New(nodes []string) *Proxy {
	return &Proxy{
		nodes:  append([]string(nil), nodes...),
		client: &http.Client{Timeout: DefaultTimeout},
		rand:   rand.New(rand.NewSource(time.Now().UnixNano())),
	}
}

// Nodes returns the upstream URLs.
func (p *Proxy) Nodes() []string { return append([]string(nil), p.nodes...) }

// ForModules returns a forwarder for a transport exposing the given modules: only
// calls in DefaultNamespaces that are also in modules are forwarded. A nil
// modules list (IPC, which exposes everything) forwards all DefaultNamespaces.
func (p *Proxy) ForModules(modules []string) rpc.Forwarder {
	allowed := make(map[string]bool)
	for _, ns := range DefaultNamespaces {
		allowed[ns] = modules == nil
	}
	for _, m := range modules {
		if _, ok := allowed[m]; ok {
			allowed[m] = true
		}
	}
	return &forwarder{p: p, allowed: allowed}
}

type forwarder struct {
	p       *Proxy
	allowed map[string]bool
}

func (f *forwarder) Forward(ctx context.Context, method string, params json.RawMessage) (json.RawMessage, bool, error) {
	if rpc.IsProxiedRequest(ctx) {
		return nil, false, nil // already forwarded once: serve locally, never loop
	}
	ns := method
	if i := strings.IndexByte(method, '_'); i >= 0 {
		ns = method[:i]
	}
	if !f.allowed[ns] || localOnlyMethods[method] {
		return nil, false, nil
	}
	res, err := f.p.call(ctx, method, params)
	return res, true, err
}

// call sends method to the upstreams and returns the first JSON-RPC answer.
func (p *Proxy) call(ctx context.Context, method string, params json.RawMessage) (json.RawMessage, error) {
	if len(params) == 0 {
		params = json.RawMessage("[]")
	}
	body, err := json.Marshal(&request{Version: "2.0", ID: 1, Method: method, Params: params})
	if err != nil {
		return nil, err
	}
	if stickyMethods[method] {
		res, err := p.send(ctx, p.nodes[0], body)
		if err != nil && !isUpstreamError(err) {
			log.Warn("Proxy node failed", "node", p.nodes[0], "method", method, "err", err)
			return nil, fmt.Errorf("proxy node %d failed: %v", 0, err)
		}
		return res, err
	}
	var lastErr error
	for _, i := range p.order() {
		res, err := p.send(ctx, p.nodes[i], body)
		if err == nil || isUpstreamError(err) {
			return res, err
		}
		lastErr = err
		log.Debug("Proxy node failed, trying next", "node", p.nodes[i], "method", method, "err", err)
		if ctx.Err() != nil {
			break // caller gave up
		}
	}
	log.Warn("All proxy nodes failed", "method", method, "err", lastErr)
	return nil, fmt.Errorf("all proxy nodes failed: %v", lastErr)
}

func (p *Proxy) order() []int {
	p.randMu.Lock()
	defer p.randMu.Unlock()
	return p.rand.Perm(len(p.nodes))
}

type request struct {
	Version string          `json:"jsonrpc"`
	ID      int             `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type response struct {
	Version string          `json:"jsonrpc"`
	Result  json.RawMessage `json:"result"`
	Error   *UpstreamError  `json:"error"`
}

// UpstreamError is a JSON-RPC error returned by an upstream node. It is passed
// back to the caller unchanged (code, message and data).
type UpstreamError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

func (e *UpstreamError) Error() string  { return e.Message }
func (e *UpstreamError) ErrorCode() int { return e.Code }
func (e *UpstreamError) ErrorData() interface{} {
	if len(e.Data) == 0 {
		return nil
	}
	return e.Data
}

func isUpstreamError(err error) bool {
	var ue *UpstreamError
	return errors.As(err, &ue)
}

// send performs one upstream attempt. A non-UpstreamError error means the node
// could not be used (transport failure, bad status, unparseable body).
func (p *Proxy) send(ctx context.Context, node string, body []byte) (json.RawMessage, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, node, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set(rpc.ProxiedHeader, "1")
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := ioutil.ReadAll(io.LimitReader(resp.Body, maxResponseSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxResponseSize {
		return nil, errors.New("upstream response too large")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("upstream HTTP status %s", resp.Status)
	}
	var r response
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("invalid upstream response: %v", err)
	}
	if r.Error != nil {
		return nil, r.Error
	}
	if r.Result == nil {
		return nil, errors.New("invalid upstream response: no result or error")
	}
	return r.Result, nil
}
