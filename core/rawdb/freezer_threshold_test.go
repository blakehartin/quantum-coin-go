package rawdb

import (
	"math/big"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/quantumcoinproject/quantum-coin-go/common"
	"github.com/quantumcoinproject/quantum-coin-go/core/types"
	"github.com/quantumcoinproject/quantum-coin-go/params"
)

// TestFreezerThresholdDefault checks that a zero threshold selects the
// historical default, so callers that do not set --freezerthreshold keep
// exactly the previous behaviour.
func TestFreezerThresholdDefault(t *testing.T) {
	f, err := newFreezer(filepath.Join(ubfTempDir(t), "ancient"), "test/", false, FreezerModeSkipAppend, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if got := atomic.LoadUint64(&f.threshold); got != params.FreezerFullImmutabilityThreshold {
		t.Fatalf("threshold: got %d, want %d", got, params.FreezerFullImmutabilityThreshold)
	}
}

// TestFreezerThresholdCustom checks that a custom threshold controls how many
// recent blocks stay in the key-value store in skipappend (compact) mode.
func TestFreezerThresholdCustom(t *testing.T) {
	const (
		threshold = uint64(params.FreezerMinThreshold)
		head      = uint64(600)
	)
	f, err := newFreezer(filepath.Join(ubfTempDir(t), "ancient"), "test/", false, FreezerModeSkipAppend, threshold)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	db := NewMemoryDatabase()
	hashes := make([]common.Hash, head+1)
	parent := common.Hash{}
	for n := uint64(0); n <= head; n++ {
		header := &types.Header{
			ParentHash:  parent,
			Number:      new(big.Int).SetUint64(n),
			TxHash:      types.EmptyRootHash,
			ReceiptHash: types.EmptyRootHash,
		}
		hash := header.Hash()
		WriteHeader(db, header)
		WriteBody(db, hash, n, &types.Body{})
		WriteReceipts(db, hash, n, types.Receipts{})
		WriteTd(db, hash, n, big.NewInt(int64(n+1)))
		WriteCanonicalHash(db, hash, n)
		hashes[n] = hash
		parent = hash
	}
	WriteHeadBlockHash(db, hashes[head])

	f.wg.Add(1)
	go func() {
		defer f.wg.Done()
		f.freeze(db)
	}()
	// The first pass freezes immediately; one trigger round trip waits for it.
	trigger := make(chan struct{}, 1)
	f.trigger <- trigger
	<-trigger

	wantFrozen := head - threshold + 1
	if got, _ := f.Ancients(); got != wantFrozen {
		t.Fatalf("frozen: got %d, want %d", got, wantFrozen)
	}
	// Genesis is always kept; frozen non-genesis blocks are gone from the kv store.
	if ReadHeaderRLP(db, hashes[0], 0) == nil {
		t.Fatal("genesis header deleted")
	}
	if ReadHeaderRLP(db, hashes[1], 1) != nil {
		t.Fatal("block 1 should have been removed")
	}
	if ReadHeaderRLP(db, hashes[wantFrozen-1], wantFrozen-1) != nil {
		t.Fatalf("block %d should have been removed", wantFrozen-1)
	}
	// The most recent `threshold` blocks remain.
	if ReadHeaderRLP(db, hashes[wantFrozen], wantFrozen) == nil {
		t.Fatalf("block %d should have been kept", wantFrozen)
	}
	if ReadHeaderRLP(db, hashes[head], head) == nil {
		t.Fatal("head block should have been kept")
	}
}
