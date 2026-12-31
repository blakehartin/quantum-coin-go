package defaults

import "testing"

func resetBreakglassForTest(t *testing.T) {
	t.Helper()
	if err := SetCryptoBreakGlassBlock(0); err != nil {
		t.Fatalf("reset crypto breakglass: %v", err)
	}
	if err := SetValidatorBreakglassBlock(0); err != nil {
		t.Fatalf("reset validator breakglass: %v", err)
	}
	t.Cleanup(func() {
		_ = SetCryptoBreakGlassBlock(0)
		_ = SetValidatorBreakglassBlock(0)
	})
}

// TestValidatorBreakglassUnsetIsNoop: with the flag unset, nothing changes for any block.
func TestValidatorBreakglassUnsetIsNoop(t *testing.T) {
	resetBreakglassForTest(t)
	for _, bn := range []uint64{0, 1, DefaultConfig.PosConfig.SigAlgSwitchBlock, DefaultConfig.PosConfig.GasV3StartBlock, ^uint64(0)} {
		if IsValidatorBreakglassMode(bn) {
			t.Fatalf("IsValidatorBreakglassMode(%d) true while unset", bn)
		}
	}
}

// TestValidatorBreakglassSetOnce covers set-once / reset semantics and the
// below-SigAlgSwitchBlock rejection.
func TestValidatorBreakglassSetOnce(t *testing.T) {
	resetBreakglassForTest(t)
	sw := DefaultConfig.PosConfig.SigAlgSwitchBlock

	if err := SetValidatorBreakglassBlock(1); err == nil {
		t.Fatalf("expected error for block below SigAlgSwitchBlock")
	}
	if err := SetValidatorBreakglassBlock(sw - 1); err == nil {
		t.Fatalf("expected error for SigAlgSwitchBlock-1")
	}
	if IsValidatorBreakglassMode(^uint64(0)) {
		t.Fatalf("rejected value must not be applied")
	}
	if err := SetValidatorBreakglassBlock(sw); err != nil {
		t.Fatalf("set at SigAlgSwitchBlock: %v", err)
	}
	if err := SetValidatorBreakglassBlock(sw + 1); err == nil {
		t.Fatalf("expected already-set error")
	}
	if IsValidatorBreakglassMode(sw-1) || !IsValidatorBreakglassMode(sw) || !IsValidatorBreakglassMode(sw+1) {
		t.Fatalf("IsValidatorBreakglassMode boundary wrong")
	}
	if err := SetValidatorBreakglassBlock(0); err != nil {
		t.Fatalf("reset: %v", err)
	}
	if IsValidatorBreakglassMode(sw) {
		t.Fatalf("still active after reset")
	}
}

// TestValidatorBreakglassLeavesTxnRules: validator breakglass must not touch the
// transaction-facing predicates.
func TestValidatorBreakglassLeavesTxnRules(t *testing.T) {
	resetBreakglassForTest(t)
	sw := DefaultConfig.PosConfig.SigAlgSwitchBlock
	blocks := []uint64{sw - 1, sw, sw + 1, DefaultConfig.PosConfig.GasV3StartBlock, 10000000}

	want := make(map[uint64]bool)
	for _, bn := range blocks {
		want[bn] = IsSigAlgSwitchMode(bn)
	}
	if err := SetValidatorBreakglassBlock(sw); err != nil {
		t.Fatalf("set: %v", err)
	}
	for _, bn := range blocks {
		if got := IsSigAlgSwitchMode(bn); got != want[bn] {
			t.Fatalf("IsSigAlgSwitchMode(%d) changed: got %v want %v", bn, got, want[bn])
		}
		if IsCryptoBreakglassMode(bn) {
			t.Fatalf("IsCryptoBreakglassMode(%d) true under validator breakglass", bn)
		}
	}
}

// TestGetMaxGasLimitValidatorBreakglass: the breakglass ceilings apply from the
// validator breakglass block, switching at GasV3StartBlock; normal ceilings before it.
func TestGetMaxGasLimitValidatorBreakglass(t *testing.T) {
	resetBreakglassForTest(t)
	n := DefaultConfig.PosConfig.SigAlgSwitchBlock
	forkBlock := DefaultConfig.PosConfig.GasV3StartBlock
	if n >= forkBlock-1 {
		t.Fatalf("test assumes SigAlgSwitchBlock (%d) < GasV3StartBlock-1 (%d)", n, forkBlock-1)
	}

	before := GetMaxGasLimit(n - 1)
	if err := SetValidatorBreakglassBlock(n); err != nil {
		t.Fatalf("set: %v", err)
	}
	if got := GetMaxGasLimit(n - 1); got != before {
		t.Fatalf("below validator breakglass: got %d, want %d", got, before)
	}
	if got := GetMaxGasLimit(forkBlock - 1); got != DefaultConfig.BreakglassDefaultGasLimit {
		t.Fatalf("pre-fork: got %d, want %d", got, DefaultConfig.BreakglassDefaultGasLimit)
	}
	if got := GetMaxGasLimit(forkBlock); got != DefaultConfig.BreakglassDefaultGasLimitV2 {
		t.Fatalf("at-fork: got %d, want %d", got, DefaultConfig.BreakglassDefaultGasLimitV2)
	}
	if got := GetMaxGasLimit(forkBlock + 1); got != DefaultConfig.BreakglassDefaultGasLimitV2 {
		t.Fatalf("post-fork: got %d, want %d", got, DefaultConfig.BreakglassDefaultGasLimitV2)
	}
}
