package rpcproxy

import (
	"context"
	"encoding/json"
	"io/ioutil"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/quantumcoinproject/quantum-coin-go/rpc"
)

// upstream is a fake JSON-RPC node answering every call with result.
type upstream struct {
	srv     *httptest.Server
	hits    int32
	lastHdr http.Header
	lastReq request
}

func newUpstream(t *testing.T, result string) *upstream {
	u := &upstream{}
	u.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&u.hits, 1)
		u.lastHdr = r.Header.Clone()
		body, _ := ioutil.ReadAll(r.Body)
		json.Unmarshal(body, &u.lastReq)
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":` + result + `}`))
	}))
	t.Cleanup(u.srv.Close)
	return u
}

func deadURL(t *testing.T) string {
	s := httptest.NewServer(http.NotFoundHandler())
	url := s.URL
	s.Close()
	return url
}

func TestParseNodes(t *testing.T) {
	nodes, err := ParseNodes([]byte(`["10.0.0.1:8545", " 127.0.0.1:9 ", "https://rpc.example.org/x", "[::1]:8545"]`))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"http://10.0.0.1:8545", "http://127.0.0.1:9", "https://rpc.example.org/x", "http://[::1]:8545"}
	if strings.Join(nodes, ",") != strings.Join(want, ",") {
		t.Fatalf("got %v want %v", nodes, want)
	}
	for _, bad := range []string{``, `{}`, `[]`, `[""]`, `["10.0.0.1"]`, `[":8545"]`, `["ws://1.2.3.4:8546"]`, `[1]`} {
		if _, err := ParseNodes([]byte(bad)); err == nil {
			t.Errorf("expected error for %q", bad)
		}
	}
}

func TestLoadNodes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "proxynodes.json")
	if err := os.WriteFile(path, []byte(`["127.0.0.1:8545"]`), 0600); err != nil {
		t.Fatal(err)
	}
	nodes, err := LoadNodes(path)
	if err != nil || len(nodes) != 1 || nodes[0] != "http://127.0.0.1:8545" {
		t.Fatalf("got %v %v", nodes, err)
	}
	if _, err := LoadNodes(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestForwardRandomSpread(t *testing.T) {
	a, b := newUpstream(t, `"0x1"`), newUpstream(t, `"0x1"`)
	f := New([]string{a.srv.URL, b.srv.URL}).ForModules([]string{"eth"})
	for i := 0; i < 64; i++ {
		res, handled, err := f.Forward(context.Background(), "eth_blockNumber", nil)
		if !handled || err != nil || string(res) != `"0x1"` {
			t.Fatalf("got %s %v %v", res, handled, err)
		}
	}
	if a.hits == 0 || b.hits == 0 {
		t.Fatalf("calls not spread: a=%d b=%d", a.hits, b.hits)
	}
	if a.lastHdr.Get(rpc.ProxiedHeader) != "1" {
		t.Fatal("proxied header not set on upstream request")
	}
	if a.lastReq.Method != "eth_blockNumber" || string(a.lastReq.Params) != "[]" {
		t.Fatalf("bad upstream request %+v", a.lastReq)
	}
}

func TestForwardFailover(t *testing.T) {
	good := newUpstream(t, `"0x2"`)
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusBadGateway)
	}))
	defer bad.Close()
	f := New([]string{deadURL(t), bad.URL, good.srv.URL}).ForModules(nil)
	for i := 0; i < 10; i++ {
		res, handled, err := f.Forward(context.Background(), "eth_chainId", json.RawMessage(`[]`))
		if !handled || err != nil || string(res) != `"0x2"` {
			t.Fatalf("got %s %v %v", res, handled, err)
		}
	}
}

func TestForwardAllDown(t *testing.T) {
	f := New([]string{deadURL(t), deadURL(t)}).ForModules(nil)
	_, handled, err := f.Forward(context.Background(), "eth_chainId", nil)
	if !handled || err == nil || !strings.Contains(err.Error(), "all proxy nodes failed") {
		t.Fatalf("got %v %v", handled, err)
	}
}

func TestForwardUpstreamErrorPassthrough(t *testing.T) {
	var errHits int32
	errNode := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&errHits, 1)
		w.Write([]byte(`{"jsonrpc":"2.0","id":1,"error":{"code":3,"message":"execution reverted","data":"0x08c379a0"}}`))
	}))
	defer errNode.Close()

	// Code, message and data come back unchanged.
	_, handled, err := New([]string{errNode.URL}).ForModules(nil).Forward(context.Background(), "eth_call", nil)
	ue, ok := err.(*UpstreamError)
	if !handled || !ok || ue.ErrorCode() != 3 || ue.Error() != "execution reverted" || ue.ErrorData() == nil || string(ue.Data) != `"0x08c379a0"` {
		t.Fatalf("got %v %#v", handled, err)
	}

	// A JSON-RPC error is an answer: it must not fail over to another node,
	// so every call hits exactly one upstream.
	other := newUpstream(t, `"0x0"`)
	f := New([]string{errNode.URL, other.srv.URL}).ForModules(nil)
	atomic.StoreInt32(&errHits, 0)
	const n = 40
	var errs int32
	for i := 0; i < n; i++ {
		if _, _, err := f.Forward(context.Background(), "eth_call", nil); err != nil {
			errs++
		}
	}
	if errHits+other.hits != n || errs != errHits || errHits == 0 {
		t.Fatalf("errHits=%d otherHits=%d errs=%d", errHits, other.hits, errs)
	}
}

func TestForwardNullResult(t *testing.T) {
	u := newUpstream(t, `null`)
	res, handled, err := New([]string{u.srv.URL}).ForModules(nil).Forward(context.Background(), "eth_getTransactionReceipt", json.RawMessage(`["0x00"]`))
	if !handled || err != nil || string(res) != "null" {
		t.Fatalf("got %q %v %v", res, handled, err)
	}
}

func TestForwardStickyFilters(t *testing.T) {
	first, second := newUpstream(t, `"0xf"`), newUpstream(t, `"0xf"`)
	f := New([]string{first.srv.URL, second.srv.URL}).ForModules(nil)
	for m := range stickyMethods {
		for i := 0; i < 8; i++ {
			if _, _, err := f.Forward(context.Background(), m, nil); err != nil {
				t.Fatal(err)
			}
		}
	}
	if second.hits != 0 || first.hits != int32(8*len(stickyMethods)) {
		t.Fatalf("filter calls not pinned to first node: first=%d second=%d", first.hits, second.hits)
	}
	// No failover for sticky calls: filter state only lives on the first node.
	f = New([]string{deadURL(t), second.srv.URL}).ForModules(nil)
	if _, handled, err := f.Forward(context.Background(), "eth_getFilterChanges", nil); !handled || err == nil {
		t.Fatalf("expected error, got %v %v", handled, err)
	}
	if second.hits != 0 {
		t.Fatal("sticky call failed over")
	}
}

func TestForwardNotHandled(t *testing.T) {
	u := newUpstream(t, `"x"`)
	p := New([]string{u.srv.URL})
	cases := []struct {
		modules []string
		method  string
	}{
		{nil, "admin_peers"},
		{nil, "personal_listAccounts"},
		{nil, "web3_clientVersion"},
		{nil, "eth_accounts"},
		{nil, "eth_sendTransaction"},
		{nil, "eth_sign"},
		{nil, "nonamespace"},
		{[]string{"net", "web3"}, "eth_blockNumber"}, // eth not enabled on this transport
	}
	for _, c := range cases {
		if _, handled, _ := p.ForModules(c.modules).Forward(context.Background(), c.method, nil); handled {
			t.Errorf("%s with modules %v should be served locally", c.method, c.modules)
		}
	}
	// A request already forwarded by another node is never forwarded again.
	ctx := rpc.WithProxiedRequest(context.Background())
	if _, handled, _ := p.ForModules(nil).Forward(ctx, "eth_blockNumber", nil); handled {
		t.Error("proxied request forwarded again")
	}
	if u.hits != 0 {
		t.Fatalf("upstream hit %d times", u.hits)
	}
	if _, handled, _ := p.ForModules([]string{"eth", "net", "txpool"}).Forward(context.Background(), "txpool_status", nil); !handled {
		t.Error("txpool_status should be forwarded")
	}
	for _, m := range []string{"proofofstake_getBlockConsensusData", "proofofstake_getBlockConsensusDataWithSignatures", "proofofstake_listValidators"} {
		if _, handled, _ := p.ForModules([]string{"eth", "proofofstake"}).Forward(context.Background(), m, json.RawMessage(`["0x3e8"]`)); !handled {
			t.Errorf("%s should be forwarded", m)
		}
		if _, handled, _ := p.ForModules([]string{"eth"}).Forward(context.Background(), m, nil); handled {
			t.Errorf("%s forwarded on a transport without proofofstake enabled", m)
		}
	}
}
