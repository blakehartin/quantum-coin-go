package defaults

import (
	"errors"
	"math"
	"math/big"
	"os"

	"github.com/quantumcoinproject/quantum-coin-go/common"
	"github.com/quantumcoinproject/quantum-coin-go/log"
	"github.com/quantumcoinproject/quantum-coin-go/params"
)

const BASIC_TXN_GAS = uint64(21000)

// NotScheduled marks a fork activation height that has not been agreed yet. A gate
// set to this value never activates, so the fix is compiled in but dormant until a
// real height is chosen.
const NotScheduled = uint64(math.MaxUint64)

// MIN_DYNAMIC_GAS_LIMIT is the floor block gas limit (~100 basic txns) used by the
// dynamic gas-limit scheme that activates at GasV2StartBlock.
const MIN_DYNAMIC_GAS_LIMIT = uint64(2100000)

var DEFAULT_PRICE = int64(47619047619047600)
var SigningContextLevel1Multiplier = int64(20)
var SigningContextLevel2Multiplier = int64(30)
var cryptoBreakglassBlock uint64 = 0
var validatorBreakglassBlock uint64 = 0
var signingMode byte = 1 //crypto.DILITHIUM_ED25519_SPHINCS_COMPACT_ID)
var okConfig bool = LoadDefaultConfig()

func GetGasLimit(blockNumber uint64) uint64 {
	if blockNumber < DefaultConfig.GasPriceStartBlock {
		return DefaultConfig.DefaultGasLimit
	} else {
		return DefaultConfig.DefaultGasLimit
	}
}

func GetMaxTransactionsForBlock(blockNumber uint64) int {
	if IsGasV3(blockNumber) {
		return int(DefaultConfig.DefaultGasLimitV2 / BASIC_TXN_GAS)
	}
	return int(DefaultConfig.DefaultGasLimit / BASIC_TXN_GAS)
}

// GetMaxGasLimit returns the maximum allowed block gas limit for the dynamic gas-limit
// scheme: the normal default, or a reduced cap when breakglass mode is active. Both
// ceilings drop once GasV3StartBlock is active.
func GetMaxGasLimit(blockNumber uint64) uint64 {
	if IsCryptoBreakglassMode(blockNumber) {
		if IsGasV3(blockNumber) {
			return DefaultConfig.BreakglassDefaultGasLimitV2
		}
		return DefaultConfig.BreakglassDefaultGasLimit
	}
	// Validator breakglass applies the same reduced ceiling. Crypto breakglass, handled
	// above, always returns first and therefore keeps precedence.
	if IsValidatorBreakglassMode(blockNumber) {
		if IsGasV3(blockNumber) {
			return DefaultConfig.BreakglassDefaultGasLimitV2
		}
		return DefaultConfig.BreakglassDefaultGasLimit
	}
	if IsGasV3(blockNumber) {
		return DefaultConfig.DefaultGasLimitV2
	}
	return DefaultConfig.DefaultGasLimit
}

func SetCryptoBreakGlassBlock(blockNumber uint64) error {
	if cryptoBreakglassBlock > 0 && blockNumber != 0 {
		return errors.New("SetCryptoBreakGlassBlock already set")
	}
	cryptoBreakglassBlock = blockNumber
	return nil
}

func IsCryptoBreakglassMode(blockNumber uint64) bool {
	return cryptoBreakglassBlock != 0 && blockNumber >= cryptoBreakglassBlock
}

// SetValidatorBreakglassBlock sets the block from which consensus messages must be
// signed with the qualified full signing scheme (MLDSA full), while regular
// transactions keep their normal signing rules. Set-once; 0 resets. It must not be
// below SigAlgSwitchBlock: before it, full-sign consensus uses the legacy context
// and scheme, which the MLDSA full verifier rejects, so consensus would halt.
func SetValidatorBreakglassBlock(blockNumber uint64) error {
	if validatorBreakglassBlock > 0 && blockNumber != 0 {
		return errors.New("SetValidatorBreakglassBlock already set")
	}
	if blockNumber != 0 && blockNumber < DefaultConfig.PosConfig.SigAlgSwitchBlock {
		return errors.New("SetValidatorBreakglassBlock block number is below SigAlgSwitchBlock")
	}
	validatorBreakglassBlock = blockNumber
	return nil
}

// IsValidatorBreakglassMode reports whether validator (consensus-only) breakglass
// mode is active at the given block. Always false when unset (0).
func IsValidatorBreakglassMode(blockNumber uint64) bool {
	return validatorBreakglassBlock != 0 && blockNumber >= validatorBreakglassBlock
}

// IsGasTipActive reports whether gas tip / priority fee support is active at the
// given block number (from GasTipStartBlock onward).
func IsGasTipActive(blockNumber uint64) bool {
	return blockNumber >= DefaultConfig.PosConfig.GasTipStartBlock
}

// IsConsensusMalleabilityV1 reports whether the consensus/header malleability
// hardening (see ConsensusMalleabilityV1StartBlock) is active at the given block
// number. All consensus-affecting malleability checks are gated behind this so they
// only apply from a finalized activation height and never retroactively reject
// historical blocks.
func IsConsensusMalleabilityV1(blockNumber uint64) bool {
	return blockNumber >= DefaultConfig.PosConfig.ConsensusMalleabilityV1StartBlock
}

// IsUpstreamConsensusFixesV1 reports whether the upstream-derived consensus fix
// bundle (see UpstreamConsensusFixesV1StartBlock) is active at the given block
// number. Every fix behind this gate changes the state transition, so it must
// only apply from a finalized activation height and never retroactively.
func IsUpstreamConsensusFixesV1(blockNumber uint64) bool {
	return blockNumber >= DefaultConfig.PosConfig.UpstreamConsensusFixesV1StartBlock
}

// IsUpstreamConsensusFixesV1Big is the *big.Int form for EVM call sites, which
// carry the block number as a *big.Int. A nil block number is treated as
// pre-activation so that callers without block context never activate the fork.
func IsUpstreamConsensusFixesV1Big(blockNumber *big.Int) bool {
	if blockNumber == nil {
		return false
	}
	if !blockNumber.IsUint64() {
		// Beyond uint64 range: past every schedulable height, but still inactive
		// when the fork is unscheduled.
		return DefaultConfig.PosConfig.UpstreamConsensusFixesV1StartBlock != NotScheduled
	}
	return IsUpstreamConsensusFixesV1(blockNumber.Uint64())
}

// IsGasV3 reports whether the reduced gas-limit ceilings (see GasV3StartBlock) are
// active at the given block number. Consensus-affecting: it changes the valid
// header.GasLimit range, the dynamic gas-limit computation, and the
// max-transactions-per-block bound, so it only applies from a scheduled activation
// height and never retroactively.
func IsGasV3(blockNumber uint64) bool {
	return blockNumber >= DefaultConfig.PosConfig.GasV3StartBlock
}

// IsBlockTimeBindingV1 reports whether header.Time must equal the value derived
// from the consensus-agreed BlockTime (see BlockTimeBindingV1StartBlock). This is
// consensus-affecting, so it only applies from a finalized activation height and
// never retroactively.
func IsBlockTimeBindingV1(blockNumber uint64) bool {
	return blockNumber >= DefaultConfig.PosConfig.BlockTimeBindingV1StartBlock
}

func IsSigAlgSwitchMode(blockNumber uint64) bool {
	if blockNumber >= DefaultConfig.PosConfig.SigAlgSwitchBlock {
		if cryptoBreakglassBlock != 0 && blockNumber >= cryptoBreakglassBlock {
			return false
		}
		return true
	}
	return false
}

func SetCryptoSigningMode(signMode byte) {
	signingMode = signMode
}

func GetSigningMode() byte {
	return signingMode
}

type ProofOfStakeConfig struct {
	SLASH_AMOUNT    *big.Int
	SLASH_AMOUNT_V2 *big.Int

	RewardStartBlockNumber uint64
	SlashStartBlockNumber  uint64

	FULL_SIGN_PROPOSAL_CUTOFF_BLOCK     uint64
	FULL_SIGN_PROPOSAL_FREQUENCY_BLOCKS uint64

	STAKING_CONTRACT_V2_CUTOFF_BLOCK  uint64
	CONSENSUS_CONTEXT_START_BLOCK     uint64
	CONSENSUS_CONTEXT_MAX_BLOCK_COUNT uint64

	SystemContractV3StartBlock uint64

	// GranularBlockTimeStartBlock activates granular proposal-time alignment
	// (BlockTimeGranularity seconds, was 60s). Consensus-affecting: GetProposalTime,
	// VerifyBlockProposalTime, and VerifyBlockProposalTimeConsensus all change
	// behavior at this height.
	GranularBlockTimeStartBlock uint64

	// BlockTimeGranularity is the proposal-time alignment in seconds once
	// GranularBlockTimeStartBlock is active (before that, 60s applies).
	// Consensus-affecting: must only change together with a scheduled fork.
	BlockTimeGranularity int64

	VALIDATOR_NIL_BLOCK_START_BLOCK      uint64
	BLOCK_PROPOSER_NIL_BLOCK_START_BLOCK uint64

	CONTEXT_BASED_START_BLOCK     uint64
	CONTEXT_BASED_BLOCK_THRESHOLD uint64
	BLOCK_TIME_ORIG_START_BLOCK   uint64
	PACKET_PROTOCOL_START_BLOCK   uint64

	PROPOSAL_TIME_HASH_START_BLOCK        uint64
	BLOCK_PROPOSER_OFFLINE_V2_START_BLOCK uint64

	//Note: both of the below should add upto 100
	TxnFeeRewardsPercentage int64

	SixtyVoteStartBlock uint64

	SlashV2StartBlock               uint64
	OfflineValidatorDeferStartBlock uint64

	SixtySevenVoteStartBlock uint64

	OfflineValidatorV4StartBlock uint64

	SigAlgSwitchBlock uint64

	MinOfflineProposerBlockDelay uint64

	DynamicFeeTxStartBlock     uint64
	SkipProposerStartBlock     uint64
	SkipProposerEndBlock       uint64
	ExtraDataV3StartBlock      uint64
	Normalizationv2StartBlock  uint64
	ValidatorCountV2StartBlock uint64
	GasV2StartBlock            uint64

	// GasTipStartBlock activates gas tip / priority fee support. From this block,
	// transactions are selected by effective tip subject to a 50/50 basic-vs-general
	// gas split, the tip is paid to the block proposer, and ProcessTransactions
	// enforces the split via two-pass execution. It is GasV2StartBlock + 10.
	GasTipStartBlock uint64

	// ConsensusMalleabilityV1StartBlock activates the consensus/header malleability
	// hardening: preservation and cross-check of the deciding-round proposal packet's
	// BlockTime/Txns against BlockConsensusData, strict consensus-protocol-version
	// matching (== current version), header.Time monotonicity vs parent, an InitTime
	// upper bound, and live-handler equivocation detection. Every one of these checks
	// is consensus-affecting and can reject blocks that previously verified, so this
	// MUST be replayed against full chain history before being scheduled. Mainnet is
	// intentionally set to "never" (max uint64) until a concrete activation height has
	// been finalized; only then should this be lowered to that height.
	ConsensusMalleabilityV1StartBlock uint64

	// UpstreamConsensusFixesV1StartBlock activates the consensus fixes ported from
	// upstream go-ethereum (see docs/upstream-bugfix-audit-2026-08.md). It gates:
	//
	//   - CVE-2021-39137: the identity precompile (0x04) returns its input slice by
	//     reference, so a CALL whose return region overlaps caller memory can
	//     retroactively mutate already-consumed return data. Upstream 1d9957319
	//     (v1.10.8); split Ethereum mainnet at block 13107518.
	//   - EIP-3607: reject transactions sent from an account that has code.
	//     Upstream 0658712f6 + d02c60536 (v1.10.9).
	//   - EIP-2681: reject a transaction at nonce 2^64-1, and fail CREATE/CREATE2
	//     when the creator's nonce would wrap. Upstream f32feeb26.
	//
	// Every one of these changes the state transition or block validity: blocks that
	// verify today can become invalid, and EVM output changes for contract-reachable
	// input. Activating retroactively would fork the chain, so mainnet is set to
	// NotScheduled until a concrete activation height has been agreed; only then
	// should this be lowered to that height.
	UpstreamConsensusFixesV1StartBlock uint64

	BlockTimeBindingV1StartBlock uint64

	// GasV3StartBlock reduces the maximum block gas limit from DefaultGasLimit (300M)
	// to DefaultGasLimitV2 (45M), and the breakglass maximum from
	// BreakglassDefaultGasLimit (30M) to BreakglassDefaultGasLimitV2 (9M). The dynamic
	// gas-limit scheme from GasV2StartBlock keeps operating; only its ceilings change.
	// The max-transactions-per-block bound drops proportionally. Consensus-affecting:
	// must only activate at a scheduled height, never retroactively.
	GasV3StartBlock uint64
}

type Config struct {
	PosConfig           *ProofOfStakeConfig
	DeepCheckStartBlock uint64
	GasPriceStartBlock  uint64
	// TxnFeeCutoffBlock activates the transaction-fee reward split: from this
	// block, Finalize splits base fees between the block proposer's depositor
	// (TxnFeeRewardsPercentage) and the ZERO_ADDRESS burn, and (once
	// IsGasTipActive) pays the effective tip to the depositor. Below it,
	// state_transition credits the whole charge — base fee and tip — to the
	// coinbase, which is always the zero address on this chain (effectively a
	// burn). Consensus-affecting: must only change together with a scheduled
	// fork / chain reset. Was the hardcoded core.TXN_FEE_CUTTOFF_BLOCK.
	TxnFeeCutoffBlock uint64
	DefaultGasLimit   uint64
	// DefaultGasLimitV2 is the reduced maximum block gas limit enforced once
	// GasV3StartBlock is active.
	DefaultGasLimitV2 uint64
	// BreakglassDefaultGasLimit is the reduced maximum block gas limit enforced while
	// breakglass mode is active.
	BreakglassDefaultGasLimit uint64
	// BreakglassDefaultGasLimitV2 is the maximum block gas limit enforced while
	// breakglass mode is active once GasV3StartBlock is active.
	BreakglassDefaultGasLimitV2 uint64
	ValidateSigPubStartTime     int64
	TxnStartAllowedTime         int64
	ConversionTxnLastTime       int64
	// ConversionTxnLastBlockNumber: the last block in which a transaction sent to the
	// conversion contract (0x...2000) is accepted. In any later block it is rejected at
	// consensus (core.ApplyTransaction),
	// not just by the tx pool. Consensus-affecting: must never change.
	ConversionTxnLastBlockNumber uint64
	KemSwitchTime                int64
	// BlockCheckpoints are published (number, hash) pairs; a header at a checkpoint
	// height whose hash differs is rejected at header verification. Enforced only on
	// the chain whose genesis hash matches the checkpoint at block 0, so other chains
	// (tests, private networks) built from the same config are unaffected.
	BlockCheckpoints []BlockCheckpoint
}

// BlockCheckpoint is a published, independently verifiable block hash at a height.
type BlockCheckpoint struct {
	Number uint64
	Hash   common.Hash
}

// mainnetBlockCheckpoints can be checked independently by syncing from genesis and
// comparing. Keep in ascending order; entries must never change.
var mainnetBlockCheckpoints = []BlockCheckpoint{
	{0, common.HexToHash("0x2c8127f13d50434052128a88c9c9f79a27d44a1145e51f6fd250b6e247369e99")}, //genesis; scopes the checkpoints to mainnet
	{100, common.HexToHash("0x859c77e69e57d5a41fbfdc586a0cb1ce68aafb3573d77d69392e137047207c69")},
	{1000, common.HexToHash("0x21b023efa2f12b2ae66e7e095c3df803b6eeba013ae4b382d9bef8d7df5e2978")},
	{10000, common.HexToHash("0x52caa8c4aa7427336ef3a12236ada2ed9ad10e44c50a347d45189d8b2c2a0dc7")},
	{100000, common.HexToHash("0x61179ec9a6219cd4095318b3aeff68e386b4776d6a56d05ec50cdb741f2d15d1")},
	{1000000, common.HexToHash("0x0d3c8a4caadc1960d0e9177fa0da40fab832004e1d7b361bc4847a02e08ed888")},
	//Block containing the last conversion txn (0xaa415c871e4e36cd49fec37c7bed3a01e18c9984765fa58554430f8211c1eb03,
	//April 14th, 2025, 3:48:06 PM UTC); pins the converted balances.
	{2143470, common.HexToHash("0xd74a433e4a1c09a9c955a6bbee34e57b410285e4db65cefc22658fc06015478b")},
	//ConversionTxnLastBlockNumber (last conversion block + 10).
	{2143480, common.HexToHash("0x3af0f81f2379132daf3302a292b0e606dda20122310ccec2c23f1947b1bfd159")},
	//First block at or after 00:00 UTC on the 1st of each month of 2026.
	{3291781, common.HexToHash("0x4702944833e5959374197adf002b47501e43b8cd384195fb8202c0b158dd6207")}, //Jan 1st, 2026, 12:00:00 AM UTC
	{3418431, common.HexToHash("0x3833a85b41b62611a8b1e52060a994117e6de61a56f6f17a31411f0a7ac758e1")}, //Feb 1st, 2026, 12:00:00 AM UTC
	{3571919, common.HexToHash("0xc3589dcded45dcb769cd54dff212ee50fc5e21d343b8b996d2795e1dd13ff790")}, //Mar 1st, 2026, 12:00:00 AM UTC
	{3735704, common.HexToHash("0x0392382a896aff00f86ca00604cab85ee07e50f89b7aa90b2ad37dd6c41a824a")}, //Apr 1st, 2026, 12:00:00 AM UTC
	{3916886, common.HexToHash("0xc877114351d60c0f79efd717c79dc9d11c31d94675a13ec9e48a5768a4cd9c94")}, //May 1st, 2026, 12:00:00 AM UTC
	{4097321, common.HexToHash("0x4fadef7b183c5c03d12124e73fa69b069944fb624d7c7d23c8a7365bae22fff4")}, //Jun 1st, 2026, 12:00:00 AM UTC
	{4266033, common.HexToHash("0x501a4efdacfeb5bcb9a30fd75a62b0f5a931af4aae8ced141453330024598cb3")}, //Jul 1st, 2026, 12:00:00 AM UTC
	{4442125, common.HexToHash("0x913026d89df60055144b5f7380f44b63f6c1478f71fd58d2d3d2d68fa761d8c3")}, //Aug 1st, 2026, 12:00:00 AM UTC
	{4621717, common.HexToHash("0xfde2f7a43f1ace0d0c9ce2a39e7cdc37d60f78278b92c60711a9b2263dda1ff8")}, //Sep 1st, 2026, 12:00:00 AM UTC
	{4811599, common.HexToHash("0xd865c66698ff30968f192e7552d0ac28fcef94da549e33d4b79a4b8087de4b53")}, //Oct 1st, 2026, 12:01:00 AM UTC
	{4985414, common.HexToHash("0x3fdfe4fc4a2c71dd8d148f71533f6dc6645796b695d5783d8aafabf74fe14535")}, //Nov 1st, 2026, 12:00:00 AM UTC
	{5000000, common.HexToHash("0x4a245e676693c8dd340ef3caf1cc07573989b1c223726a8fa898d0549b6c2b5b")},
	{5147910, common.HexToHash("0x9b170c6c1c755abae011b6d46be4f57d681d5b86b69f848bd03e5b3ced78a601")}, //Dec 1st, 2026, 12:00:00 AM UTC
}

// GetBlockCheckpoint returns the published hash for number, if it is a checkpoint height.
func GetBlockCheckpoint(number uint64) (common.Hash, bool) {
	for _, cp := range DefaultConfig.BlockCheckpoints {
		if cp.Number == number {
			return cp.Hash, true
		}
	}
	return common.Hash{}, false
}

var mainnetPosConfig = ProofOfStakeConfig{
	SLASH_AMOUNT: params.EtherToWei(big.NewInt(10)),

	SLASH_AMOUNT_V2: params.EtherToWei(big.NewInt(100)),

	RewardStartBlockNumber: uint64(277204),
	SlashStartBlockNumber:  uint64(1497600),

	FULL_SIGN_PROPOSAL_CUTOFF_BLOCK:     uint64(421888),
	FULL_SIGN_PROPOSAL_FREQUENCY_BLOCKS: uint64(4096),

	STAKING_CONTRACT_V2_CUTOFF_BLOCK:  uint64(421888),
	CONSENSUS_CONTEXT_START_BLOCK:     uint64(421888),
	CONSENSUS_CONTEXT_MAX_BLOCK_COUNT: uint64(512000),

	VALIDATOR_NIL_BLOCK_START_BLOCK:      uint64(421889),
	BLOCK_PROPOSER_NIL_BLOCK_START_BLOCK: uint64(421905),

	CONTEXT_BASED_START_BLOCK:     uint64(536000),
	CONTEXT_BASED_BLOCK_THRESHOLD: uint64(64000),
	BLOCK_TIME_ORIG_START_BLOCK:   uint64(536001),
	PACKET_PROTOCOL_START_BLOCK:   uint64(536033),

	PROPOSAL_TIME_HASH_START_BLOCK:        uint64(1507600),
	BLOCK_PROPOSER_OFFLINE_V2_START_BLOCK: uint64(1597600),

	//Note: both of the below should add upto 100
	TxnFeeRewardsPercentage: int64(50),

	SixtyVoteStartBlock: uint64(1386825),

	SlashV2StartBlock:               uint64(2082171),
	OfflineValidatorDeferStartBlock: 2082181,

	SixtySevenVoteStartBlock: uint64(2082191),

	OfflineValidatorV4StartBlock: 3426261,

	SigAlgSwitchBlock: 3426263,

	MinOfflineProposerBlockDelay: 3600,

	DynamicFeeTxStartBlock:     3426273,
	SkipProposerStartBlock:     3426273,
	SkipProposerEndBlock:       3790264,
	ExtraDataV3StartBlock:      5319208,
	Normalizationv2StartBlock:  5319218,
	ValidatorCountV2StartBlock: 5319228,
	GasV2StartBlock:            5319238,
	GasTipStartBlock:           5319248,

	SystemContractV3StartBlock: 5319258,

	GranularBlockTimeStartBlock: 5319268,
	BlockTimeGranularity:        6,

	ConsensusMalleabilityV1StartBlock: ^uint64(0),

	UpstreamConsensusFixesV1StartBlock: 5319269,

	BlockTimeBindingV1StartBlock: 5319270,

	GasV3StartBlock: 5319280,
}

var devnetPosConfig = ProofOfStakeConfig{
	SLASH_AMOUNT: params.EtherToWei(big.NewInt(10)),

	SLASH_AMOUNT_V2: params.EtherToWei(big.NewInt(100)),

	RewardStartBlockNumber: uint64(2),
	SlashStartBlockNumber:  uint64(4),

	FULL_SIGN_PROPOSAL_CUTOFF_BLOCK:     uint64(8),
	FULL_SIGN_PROPOSAL_FREQUENCY_BLOCKS: uint64(32),

	STAKING_CONTRACT_V2_CUTOFF_BLOCK:  uint64(8),
	CONSENSUS_CONTEXT_START_BLOCK:     uint64(8),
	CONSENSUS_CONTEXT_MAX_BLOCK_COUNT: uint64(128),

	VALIDATOR_NIL_BLOCK_START_BLOCK:      uint64(9),
	BLOCK_PROPOSER_NIL_BLOCK_START_BLOCK: uint64(25),

	CONTEXT_BASED_START_BLOCK:     uint64(32),
	CONTEXT_BASED_BLOCK_THRESHOLD: uint64(4),
	BLOCK_TIME_ORIG_START_BLOCK:   uint64(33),
	PACKET_PROTOCOL_START_BLOCK:   uint64(36),

	PROPOSAL_TIME_HASH_START_BLOCK:        uint64(38),
	BLOCK_PROPOSER_OFFLINE_V2_START_BLOCK: uint64(38),

	//Note: both of the below should add upto 100
	TxnFeeRewardsPercentage: int64(40),

	SixtyVoteStartBlock: uint64(42),

	SlashV2StartBlock:               uint64(44),
	OfflineValidatorDeferStartBlock: 46,

	SixtySevenVoteStartBlock: uint64(48),

	OfflineValidatorV4StartBlock: 50,

	SigAlgSwitchBlock: 52,

	MinOfflineProposerBlockDelay: 3600,

	DynamicFeeTxStartBlock:     58,
	SkipProposerStartBlock:     0,
	SkipProposerEndBlock:       0,
	ExtraDataV3StartBlock:      64,
	Normalizationv2StartBlock:  66,
	ValidatorCountV2StartBlock: 68,
	GasV2StartBlock:            70,
	GasTipStartBlock:           72,

	SystemContractV3StartBlock: 74,

	// Devnet uses 1-second granularity post-fork so header times match the wall
	// clock exactly. Devnet chains must be reset when these change.
	GranularBlockTimeStartBlock: 76,
	BlockTimeGranularity:        1,

	ConsensusMalleabilityV1StartBlock: 0,

	// Devnet activates at the next height in the sequence so the fork path is
	// exercised end to end. Devnet chains must be reset when this changes.
	UpstreamConsensusFixesV1StartBlock: 78,

	// Devnet activates the header.Time binding so the fork path is exercised end to
	// end. Devnet chains must be reset when this changes.
	BlockTimeBindingV1StartBlock: 80,

	// Devnet activates the reduced gas-limit ceilings at the next height in the
	// sequence so the fork path is exercised end to end. Devnet chains must be reset
	// when this changes.
	GasV3StartBlock: 82,
}

var MainnetConfig = &Config{
	PosConfig:                   &mainnetPosConfig,
	DeepCheckStartBlock:         uint64(3426264),
	GasPriceStartBlock:          uint64(3426265),
	TxnFeeCutoffBlock:           uint64(1607600),
	DefaultGasLimit:             300000000,
	DefaultGasLimitV2:           45000000,
	BreakglassDefaultGasLimit:   30000000,
	BreakglassDefaultGasLimitV2: 9000000,
	ValidateSigPubStartTime:     int64(1769904000), //Feb 1, 2026 12:00:00 AM
	TxnStartAllowedTime:         int64(1713052800), //April 14th, 2024
	ConversionTxnLastTime:       int64(1744675199), //April 14th, 2025, 11:59:59 PM UTC
	// The last mainnet transaction to the conversion contract was
	// 0xaa415c871e4e36cd49fec37c7bed3a01e18c9984765fa58554430f8211c1eb03 in block 2143470
	// (April 14th, 2025, 3:48:06 PM UTC); 200 conversion txns in total, none later.
	// The last block number is set 10 blocks after it; conversion txns in later blocks are rejected.
	ConversionTxnLastBlockNumber: uint64(2143480),
	KemSwitchTime:                int64(1799229600), //Jan 06, 2027 10:00:00 AM UTC
	BlockCheckpoints:             mainnetBlockCheckpoints,
}

var DevnetConfig = &Config{
	PosConfig: &devnetPosConfig,
	// DeepCheckStartBlock must stay <= PosConfig.ExtraDataV3StartBlock (and >= SigAlgSwitchBlock),
	// matching mainnet ordering, so the Extra-data produce gate (Finalize, >= DeepCheckStartBlock)
	// and verify gate (VerifyExtraData, >= ExtraDataV3StartBlock) stay aligned. Otherwise blocks in
	// [ExtraDataV3StartBlock, DeepCheckStartBlock) are sealed with empty Extra but verified as v3,
	// producing "DecodeBlockExtraData v3 error=EOF" BAD BLOCKs.
	DeepCheckStartBlock: uint64(54),
	GasPriceStartBlock:  uint64(56),
	// Devnet activates the fee split (and, once GasTipStartBlock is active, tip
	// payment to the proposer's depositor) from the same height rewards start,
	// so the path is exercised end to end. Devnet chains must be reset when
	// this changes.
	TxnFeeCutoffBlock:           uint64(2),
	DefaultGasLimit:             300000000,
	DefaultGasLimitV2:           21000000,
	BreakglassDefaultGasLimit:   30000000,
	BreakglassDefaultGasLimitV2: 9000000,
	ValidateSigPubStartTime:     int64(1769904000), //Feb 1, 2026 12:00:00 AM
	TxnStartAllowedTime:         int64(1713052800), //April 14th, 2024
	ConversionTxnLastTime:       int64(1744675199), //April 14th, 2025, 11:59:59 PM UTC
	// Devnet tx pools have always rejected conversion txns, so devnet chains contain none.
	ConversionTxnLastBlockNumber: uint64(0),
	KemSwitchTime:                int64(1713052800), //April 14th, 2025, 11:59:59 PM UTC
}

var DefaultConfig = MainnetConfig

func LoadDefaultConfig() bool {
	config := os.Getenv("Q_DEFAULT_CONFIG")
	if config == "1" {
		DefaultConfig = DevnetConfig
		log.Warn("Setting default config to DevnetConfig. Q_DEFAULT_CONFIG is set.")
	} else {
		log.Info("Setting default config to MainnetConfig")
		DefaultConfig = MainnetConfig
	}
	return true
}
