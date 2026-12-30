package defaults

import (
	"testing"
)

// TestGetMaxGasLimitGasV3 verifies the GasV3StartBlock switch of the normal gas-limit
// ceiling: DefaultGasLimit below the fork, DefaultGasLimitV2 from the fork onward.
func TestGetMaxGasLimitGasV3(t *testing.T) {
	forkBlock := DefaultConfig.PosConfig.GasV3StartBlock

	if got := GetMaxGasLimit(forkBlock - 1); got != DefaultConfig.DefaultGasLimit {
		t.Fatalf("pre-fork max gas limit: got %d, want %d", got, DefaultConfig.DefaultGasLimit)
	}
	if got := GetMaxGasLimit(forkBlock); got != DefaultConfig.DefaultGasLimitV2 {
		t.Fatalf("at-fork max gas limit: got %d, want %d", got, DefaultConfig.DefaultGasLimitV2)
	}
	if got := GetMaxGasLimit(forkBlock + 1); got != DefaultConfig.DefaultGasLimitV2 {
		t.Fatalf("post-fork max gas limit: got %d, want %d", got, DefaultConfig.DefaultGasLimitV2)
	}
}

// TestGetMaxGasLimitGasV3Breakglass verifies the GasV3StartBlock switch of the
// breakglass ceiling: BreakglassDefaultGasLimit below the fork,
// BreakglassDefaultGasLimitV2 from the fork onward.
func TestGetMaxGasLimitGasV3Breakglass(t *testing.T) {
	forkBlock := DefaultConfig.PosConfig.GasV3StartBlock

	if err := SetCryptoBreakGlassBlock(1); err != nil {
		t.Fatalf("SetCryptoBreakGlassBlock: %v", err)
	}
	t.Cleanup(func() {
		if err := SetCryptoBreakGlassBlock(0); err != nil {
			t.Errorf("reset SetCryptoBreakGlassBlock: %v", err)
		}
	})

	if got := GetMaxGasLimit(forkBlock - 1); got != DefaultConfig.BreakglassDefaultGasLimit {
		t.Fatalf("pre-fork breakglass max gas limit: got %d, want %d", got, DefaultConfig.BreakglassDefaultGasLimit)
	}
	if got := GetMaxGasLimit(forkBlock); got != DefaultConfig.BreakglassDefaultGasLimitV2 {
		t.Fatalf("at-fork breakglass max gas limit: got %d, want %d", got, DefaultConfig.BreakglassDefaultGasLimitV2)
	}
	if got := GetMaxGasLimit(forkBlock + 1); got != DefaultConfig.BreakglassDefaultGasLimitV2 {
		t.Fatalf("post-fork breakglass max gas limit: got %d, want %d", got, DefaultConfig.BreakglassDefaultGasLimitV2)
	}
}

// TestGetMaxTransactionsForBlockGasV3 verifies the max-transactions-per-block bound
// drops proportionally with the gas-limit ceiling at GasV3StartBlock.
func TestGetMaxTransactionsForBlockGasV3(t *testing.T) {
	forkBlock := DefaultConfig.PosConfig.GasV3StartBlock

	preWant := int(DefaultConfig.DefaultGasLimit / BASIC_TXN_GAS)
	postWant := int(DefaultConfig.DefaultGasLimitV2 / BASIC_TXN_GAS)

	if got := GetMaxTransactionsForBlock(forkBlock - 1); got != preWant {
		t.Fatalf("pre-fork max transactions: got %d, want %d", got, preWant)
	}
	if got := GetMaxTransactionsForBlock(forkBlock); got != postWant {
		t.Fatalf("at-fork max transactions: got %d, want %d", got, postWant)
	}
	if got := GetMaxTransactionsForBlock(forkBlock + 1); got != postWant {
		t.Fatalf("post-fork max transactions: got %d, want %d", got, postWant)
	}
}

// TestTxnFeeCutoffSchedule freezes TxnFeeCutoffBlock on both networks: mainnet
// keeps the original hardcoded core.TXN_FEE_CUTTOFF_BLOCK value (1607600) so
// historical replay is unchanged; devnet activates the fee split (and tip
// payment once GasTipStartBlock is active) from the reward start so the path
// is testable end to end.
func TestTxnFeeCutoffSchedule(t *testing.T) {
	if got := MainnetConfig.TxnFeeCutoffBlock; got != 1607600 {
		t.Errorf("mainnet TxnFeeCutoffBlock: got %d, want 1607600 (must never change: consensus replay)", got)
	}
	if got := DevnetConfig.TxnFeeCutoffBlock; got != 2 {
		t.Errorf("devnet TxnFeeCutoffBlock: got %d, want 2", got)
	}
	if DevnetConfig.TxnFeeCutoffBlock < DevnetConfig.PosConfig.RewardStartBlockNumber {
		t.Errorf("devnet TxnFeeCutoffBlock (%d) below RewardStartBlockNumber (%d): fee split is nested inside the reward branch and would silently never run",
			DevnetConfig.TxnFeeCutoffBlock, DevnetConfig.PosConfig.RewardStartBlockNumber)
	}
}

// TestGasV3Schedule freezes the GasV3 activation heights and ceiling values on both
// networks, and asserts the ordering invariants the dynamic gas-limit scheme
// (ComputeBlockGasLimit) relies on.
func TestGasV3Schedule(t *testing.T) {
	testCases := []struct {
		name           string
		config         *Config
		wantStartBlock uint64
		wantGasLimitV2 uint64
	}{
		{"mainnet", MainnetConfig, 5319280, 45000000},
		{"devnet", DevnetConfig, 82, 21000000},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			pos := tc.config.PosConfig
			if pos.GasV3StartBlock != tc.wantStartBlock {
				t.Errorf("GasV3StartBlock: got %d, want %d", pos.GasV3StartBlock, tc.wantStartBlock)
			}
			if pos.GasV3StartBlock <= pos.BlockTimeBindingV1StartBlock {
				t.Errorf("GasV3StartBlock (%d) must be after BlockTimeBindingV1StartBlock (%d)",
					pos.GasV3StartBlock, pos.BlockTimeBindingV1StartBlock)
			}
			if tc.config.DefaultGasLimitV2 != tc.wantGasLimitV2 {
				t.Errorf("DefaultGasLimitV2: got %d, want %d", tc.config.DefaultGasLimitV2, tc.wantGasLimitV2)
			}
			if tc.config.BreakglassDefaultGasLimitV2 != 9000000 {
				t.Errorf("BreakglassDefaultGasLimitV2: got %d, want 9000000", tc.config.BreakglassDefaultGasLimitV2)
			}
			// ComputeBlockGasLimit requires maxGas > minGas for every active ceiling,
			// and the reduced ceilings must not exceed the ones they replace.
			if MIN_DYNAMIC_GAS_LIMIT >= tc.config.BreakglassDefaultGasLimitV2 {
				t.Errorf("MIN_DYNAMIC_GAS_LIMIT (%d) must be below BreakglassDefaultGasLimitV2 (%d)",
					MIN_DYNAMIC_GAS_LIMIT, tc.config.BreakglassDefaultGasLimitV2)
			}
			if tc.config.BreakglassDefaultGasLimitV2 >= tc.config.DefaultGasLimitV2 {
				t.Errorf("BreakglassDefaultGasLimitV2 (%d) must be below DefaultGasLimitV2 (%d)",
					tc.config.BreakglassDefaultGasLimitV2, tc.config.DefaultGasLimitV2)
			}
			if tc.config.DefaultGasLimitV2 > tc.config.DefaultGasLimit {
				t.Errorf("DefaultGasLimitV2 (%d) must not exceed DefaultGasLimit (%d)",
					tc.config.DefaultGasLimitV2, tc.config.DefaultGasLimit)
			}
		})
	}
}

// TestConversionTxnLastBlockNumberSchedule freezes ConversionTxnLastBlockNumber: mainnet is 10 blocks
// after the last conversion txn (block 2143470); devnet never accepted conversion txns.
func TestConversionTxnLastBlockNumberSchedule(t *testing.T) {
	if got := MainnetConfig.ConversionTxnLastBlockNumber; got != 2143480 {
		t.Errorf("mainnet ConversionTxnLastBlockNumber: got %d, want 2143480 (must never change: consensus replay)", got)
	}
	if got := DevnetConfig.ConversionTxnLastBlockNumber; got != 0 {
		t.Errorf("devnet ConversionTxnLastBlockNumber: got %d, want 0", got)
	}
}

// TestMainnetBlockCheckpoints freezes the published mainnet checkpoints: ascending, the
// mainnet genesis first, and both conversion closing heights (last conversion block and
// ConversionTxnLastBlockNumber) included. Devnet has none.
func TestMainnetBlockCheckpoints(t *testing.T) {
	want := map[uint64]string{
		0:       "0x2c8127f13d50434052128a88c9c9f79a27d44a1145e51f6fd250b6e247369e99",
		100:     "0x859c77e69e57d5a41fbfdc586a0cb1ce68aafb3573d77d69392e137047207c69",
		1000:    "0x21b023efa2f12b2ae66e7e095c3df803b6eeba013ae4b382d9bef8d7df5e2978",
		10000:   "0x52caa8c4aa7427336ef3a12236ada2ed9ad10e44c50a347d45189d8b2c2a0dc7",
		100000:  "0x61179ec9a6219cd4095318b3aeff68e386b4776d6a56d05ec50cdb741f2d15d1",
		1000000: "0x0d3c8a4caadc1960d0e9177fa0da40fab832004e1d7b361bc4847a02e08ed888",
		2143470: "0xd74a433e4a1c09a9c955a6bbee34e57b410285e4db65cefc22658fc06015478b",
		2143480: "0x3af0f81f2379132daf3302a292b0e606dda20122310ccec2c23f1947b1bfd159",
		5000000: "0x4a245e676693c8dd340ef3caf1cc07573989b1c223726a8fa898d0549b6c2b5b",
		3291781: "0x4702944833e5959374197adf002b47501e43b8cd384195fb8202c0b158dd6207",
		3418431: "0x3833a85b41b62611a8b1e52060a994117e6de61a56f6f17a31411f0a7ac758e1",
		3571919: "0xc3589dcded45dcb769cd54dff212ee50fc5e21d343b8b996d2795e1dd13ff790",
		3735704: "0x0392382a896aff00f86ca00604cab85ee07e50f89b7aa90b2ad37dd6c41a824a",
		3916886: "0xc877114351d60c0f79efd717c79dc9d11c31d94675a13ec9e48a5768a4cd9c94",
		4097321: "0x4fadef7b183c5c03d12124e73fa69b069944fb624d7c7d23c8a7365bae22fff4",
		4266033: "0x501a4efdacfeb5bcb9a30fd75a62b0f5a931af4aae8ced141453330024598cb3",
		4442125: "0x913026d89df60055144b5f7380f44b63f6c1478f71fd58d2d3d2d68fa761d8c3",
		4621717: "0xfde2f7a43f1ace0d0c9ce2a39e7cdc37d60f78278b92c60711a9b2263dda1ff8",
		4811599: "0xd865c66698ff30968f192e7552d0ac28fcef94da549e33d4b79a4b8087de4b53",
		4985414: "0x3fdfe4fc4a2c71dd8d148f71533f6dc6645796b695d5783d8aafabf74fe14535",
		5147910: "0x9b170c6c1c755abae011b6d46be4f57d681d5b86b69f848bd03e5b3ced78a601",
	}
	cps := MainnetConfig.BlockCheckpoints
	if len(cps) != len(want) {
		t.Fatalf("mainnet checkpoints: got %d, want %d", len(cps), len(want))
	}
	for i, cp := range cps {
		if i > 0 && cp.Number <= cps[i-1].Number {
			t.Errorf("checkpoints not ascending at %d", cp.Number)
		}
		if w, ok := want[cp.Number]; !ok || cp.Hash.Hex() != w {
			t.Errorf("checkpoint %d: got %s, want %s", cp.Number, cp.Hash.Hex(), w)
		}
	}
	last := MainnetConfig.ConversionTxnLastBlockNumber
	if _, ok := want[last]; !ok {
		t.Errorf("ConversionTxnLastBlockNumber %d has no checkpoint", last)
	}
	if _, ok := want[last-10]; !ok {
		t.Errorf("last conversion block %d has no checkpoint", last-10)
	}
	if len(DevnetConfig.BlockCheckpoints) != 0 {
		t.Errorf("devnet checkpoints: got %d, want 0", len(DevnetConfig.BlockCheckpoints))
	}
}
