// Package proofofstake implements QuantumCoin's proof-of-stake consensus.
// Consensus packets are signed using hybrid post-quantum (PQC) signatures:
// NIST-standardized PQC in hybrid mode (e.g. Ed25519 + Dilithium/SPHINCS+ or ML-DSA/SLH-DSA).
package proofofstake

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io/ioutil"
	"math/big"
	"os"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/quantumcoinproject/circl/sign/hybridparser"
	"github.com/quantumcoinproject/quantum-coin-go/accounts"
	"github.com/quantumcoinproject/quantum-coin-go/backupmanager"
	"github.com/quantumcoinproject/quantum-coin-go/common"
	"github.com/quantumcoinproject/quantum-coin-go/crypto"
	"github.com/quantumcoinproject/quantum-coin-go/crypto/cryptobase"
	"github.com/quantumcoinproject/quantum-coin-go/crypto/hybrideds"
	"github.com/quantumcoinproject/quantum-coin-go/crypto/signaturealgorithm"
	"github.com/quantumcoinproject/quantum-coin-go/defaults"
	"github.com/quantumcoinproject/quantum-coin-go/eth/protocols/eth"
	"github.com/quantumcoinproject/quantum-coin-go/handler"
	"github.com/quantumcoinproject/quantum-coin-go/log"
	"github.com/quantumcoinproject/quantum-coin-go/node"
	"github.com/quantumcoinproject/quantum-coin-go/params"
	"github.com/quantumcoinproject/quantum-coin-go/rlp"
)

type GetBlockConsensusContextFn func(key string, blockHash common.Hash) ([32]byte, error)
type GetValidatorsFn func(blockHash common.Hash) (map[common.Address]*big.Int, error)
type DoesFinalizedTransactionExistFn func(txnHash common.Hash) (bool, error)
type ListValidatorsAsMapFn func(blockHash common.Hash) (map[common.Address]*ValidatorDetailsV2, error)

type OutOfOrderPacket struct {
	ReceivedTime time.Time
	Packet       *eth.ConsensusPacket
}

type ConsensusHandler struct {
	account                            accounts.Account
	signFn                             SignerFn
	signFnWithContext                  SignerFnWithContext
	p2pHandler                         P2PHandler
	blockStateDetailsMap               map[common.Hash]*BlockStateDetails
	outOfOrderPacketsMap               map[common.Hash]map[common.Hash]*OutOfOrderPacket
	outOfOrderPacketMapLastCleanupTime time.Time
	outerPacketLock                    sync.Mutex
	innerPacketLock                    sync.Mutex
	p2pLock                            sync.Mutex
	getValidatorsFn                    GetValidatorsFn
	listValidatorsFn                   ListValidatorsAsMapFn
	getBlockConsensusContext           GetBlockConsensusContextFn
	doesFinalizedTransactionExistFn    DoesFinalizedTransactionExistFn
	currentParentHash                  common.Hash

	timeStatMap map[string]int

	nilVoteBlocks                uint64
	okVoteBlocks                 uint64
	totalTransactions            uint64
	maxTransactionsInBlock       uint64
	maxTransactionsBlockTime     int64
	initTime                     time.Time
	initialized                  bool
	packetHashLastSentMap        map[common.Hash]time.Time
	lastRequestConsensusDataTime time.Time

	lastBlockNumber           uint64
	lastBlockNumberChangeTime time.Time

	packetStats      PacketStats
	startBlockNumber uint64

	latestBlockNumber uint64 //temporary variable
	latestBlockMutex  sync.RWMutex

	peerHandler *PeerHandler
}

type PacketStats struct {
	TotalIncomingPacketCount uint64
}

type BlockConsensusData struct {
	BlockProposer         common.Address   `json:"blockProposer" gencodec:"required"`
	VoteType              VoteType         `json:"voteType" gencodec:"required"`
	ProposalHash          common.Hash      `json:"proposalHash" gencodec:"required"`
	PrecommitHash         common.Hash      `json:"precommitHash" gencodec:"required"`
	SlashedBlockProposers []common.Address `json:"nilvotedBlockProposers" gencodec:"required"`
	Round                 byte
	SelectedTransactions  []common.Hash `json:"selectedTransactions" gencodec:"required"` //this will be a super-set of transactions that actually got executed
	BlockTime             uint64        `json:"blockTime" gencodec:"required"`
}

type BlockAdditionalConsensusData struct {
	ConsensusPackets []eth.ConsensusPacket `json:"consensusPackets" gencodec:"required"`
	InitTime         uint64                `json:"initTime" gencodec:"required"`
}

// todo: use mono clock
var BLOCK_TIMEOUT_MS = int64(60000)
var FULL_BLOCK_TIMEOUT_MS = int64(90000)
var ACK_BLOCK_TIMEOUT_MS = 300000 //relative to start of block locally
var BLOCK_CLEANUP_TIME_MS = int64(900000)
var OOP_CLEANUP_TIME_MS = int64(60000)
var OOP_PKT_CLEANUP_TIME_MS = int64(300000)
var MAX_ROUND = byte(2)
var BROADCAST_RESEND_DELAY = int64(10000)
var BROADCAST_CLEANUP_DELAY = int64(1800000)
var CONSENSUS_DATA_REQUEST_RESEND_DELAY = int64(30000)
var STARTUP_DELAY_MS = int64(120000)
var BLOCK_PERIOD_TIME_CHANGE = uint64(64) //propose timeChanges every N blocks
var ALLOWED_TIME_SKEW_MINUTES = 3.0
var SKIP_HASH_CHECK = false
var STALE_BLOCK_WARN_TIME = int64(1800 * 1000)
var BLOCK_PROPOSER_OFFLINE_NIL_BLOCK_MULTIPLIER = uint64(2)
var BLOCK_PROPOSER_OFFLINE_MAX_DELAY_BLOCK_COUNT = uint64(1024)
var BLOCK_PROPOSER_OFFLINE_MAX_DELAY_BLOCK_COUNT_V2 = uint64(16384)
var BLOCK_PROPOSER_OFFLINE_MAX_DELAY_BLOCK_COUNT_V3 = uint64(65536)

var OFFLINE_VALIDATOR_DEFER_THRESHOLD = uint64(128)
var OFFLINE_VALIDATOR_DEFER_COUNT = uint64(16384)

var MIN_VALIDATORS int = 3
var MAX_DEPOSIT_PERCENTAGE = int64(10)
var MIN_VALIDATORS_NORMALIZATION = 12

type BlockRoundState byte
type VoteType byte
type ConsensusPacketType byte
type RequestConsensusDataType byte
type NewRoundReason byte

var InvalidPacketErr = errors.New("invalid packet")
var OutOfOrderPackerErr = errors.New("packet received out of order")
var UnknownParentHashErr = errors.New("unknown parent hash")
var PacketsOverLimitErr = errors.New("packet count exceeded threshold")
var NoConsensusPacketsErr = errors.New("no consensus packets")
var UnknownPacketTypeErr = errors.New("unknown packet type")

const (
	BLOCK_STATE_UNKNOWN                   BlockRoundState = 0
	BLOCK_STATE_WAITING_FOR_PROPOSAL      BlockRoundState = 1
	BLOCK_STATE_WAITING_FOR_PROPOSAL_ACKS BlockRoundState = 2
	BLOCK_STATE_WAITING_FOR_PRECOMMITS    BlockRoundState = 3
	BLOCK_STATE_WAITING_FOR_COMMITS       BlockRoundState = 4
	BLOCK_STATE_RECEIVED_COMMITS          BlockRoundState = 5
)

const (
	CONSENSUS_PACKET_TYPE_PROPOSE_BLOCK      ConsensusPacketType = 0
	CONSENSUS_PACKET_TYPE_ACK_BLOCK_PROPOSAL ConsensusPacketType = 1
	CONSENSUS_PACKET_TYPE_PRECOMMIT_BLOCK    ConsensusPacketType = 2
	CONSENSUS_PACKET_TYPE_COMMIT_BLOCK       ConsensusPacketType = 3

	CONSENSUS_PACKET_TYPE_CAPABILITY ConsensusPacketType = 6
	CONSENSUS_PACKET_TYPE_SYNC       ConsensusPacketType = 7

	// CONSENSUS_PACKET_TYPE_INVALID is returned by getPacketType for malformed
	// packets whose consensus data is too short to carry a type byte. It is
	// deliberately outside every valid type range so existing range checks and
	// type comparisons reject it.
	CONSENSUS_PACKET_TYPE_INVALID ConsensusPacketType = 255

	PROPOSAL_KEY_PREFIX     = "proposal"
	ACK_PROPOSAL_KEY_PREFIX = "ackProposal"
	PRECOMMIT_KEY_PREFIX    = "precommit"
	COMMIT_KEY_PREFIX       = "commit"
	TOTAL_KEY_PREFIX        = "total"
)

const (
	VOTE_TYPE_OK  VoteType = 1
	VOTE_TYPE_NIL VoteType = 2
)

const (
	MAX_VALIDATORS                                        int = 128
	MAX_VALIDATORS_FIRST_PASS_VALIDATOR_SELECTION_CUTOFF  int = 42
	MAX_VALIDATORS_SECOND_PASS_VALIDATOR_SELECTION_CUTOFF int = MAX_VALIDATORS_FIRST_PASS_VALIDATOR_SELECTION_CUTOFF + 42
)

const (
	NEW_ROUND_REASON_START                                NewRoundReason = 1
	NEW_ROUND_REASON_WAIT_ACK_BLOCK_PROPOSAL_TIMEOUT      NewRoundReason = 2
	NEW_ROUND_REASON_WAIT_ACK_BLOCK_PROPOSAL_HIGHER_ROUND NewRoundReason = 3
	NEW_ROUND_REASON_WAIT_PRECOMMIT_TIMEOUT               NewRoundReason = 4
)

const (
	GENESIS_BLOCK_HASH = "0x2c8127f13d50434052128a88c9c9f79a27d44a1145e51f6fd250b6e247369e99"
	GEN_BLOCK_HASH     = "2c8127f13d50434052128a88c9c9f79a27d44a1145e51f6fd250b6e247369e99"
)

var (
	//Use genesis block as context, so that cryptographic state-proof using full-signature-mode can be verified using the genesis file itself (if signatures from proposal blocks of genesis validators are available as well).
	//Eventually when 70% (staked coins) of genesis proposers have full-signed proposal blocks that also contain genesis hash as part of the message, it means that the first state-proof is achieved for the chain.
	FULL_SIGN_CONTEXT    = append(common.Hex2Bytes(GENESIS_BLOCK_HASH), []byte{byte(crypto.DILITHIUM_ED25519_SPHINCS_FULL_ID)}...)
	FULL_SIGN_CONTEXT_V2 = append([]byte{byte(crypto.MLDSA_ED25519_SLHDSA_FULL_ID)}, common.Hex2Bytes(GEN_BLOCK_HASH)...)
)

var (
	MIN_VALIDATOR_DEPOSIT                                  *big.Int       = params.EtherToWei(big.NewInt(5000000))
	MIN_BLOCK_DEPOSIT                                      *big.Int       = params.EtherToWei(big.NewInt(500000000000))
	MIN_BLOCK_TRANSACTION_WEIGHTED_PROPOSALS_PERCENTAGE    *big.Int       = big.NewInt(70)
	MIN_BLOCK_TRANSACTION_WEIGHTED_PROPOSALS_PERCENTAGE_V2 *big.Int       = big.NewInt(60)
	MIN_BLOCK_TRANSACTION_WEIGHTED_PROPOSALS_PERCENTAGE_V3 *big.Int       = big.NewInt(67) //66.7 round off to 67, so there can be no permanent forked chain
	ZERO_HASH                                              common.Hash    = common.BytesToHash([]byte{0})
	ZERO_ADDRESS                                           common.Address = common.BytesToAddress([]byte{0})
	MAX_VALIDATOR_SELECTION_MIN_PERCENTAGE                                = big.NewInt(85) //(100 * 51) / MIN_BLOCK_TRANSACTION_WEIGHTED_PROPOSALS_PERCENTAGE_V2. This is to ensure worst case minimum of 51% of total staked coins needed to create a block
)

type BlockRoundDetails struct {
	Round byte

	proposalPacket     *eth.ConsensusPacket
	proposalAckPackets map[common.Address]*eth.ConsensusPacket
	precommitPackets   map[common.Address]*eth.ConsensusPacket
	commitPackets      map[common.Address]*eth.ConsensusPacket

	state                BlockRoundState
	precommitHash        common.Hash
	blockVoteType        VoteType
	blockProposalDetails *ProposalDetails
	proposalHash         common.Hash
	proposalTxns         []common.Hash

	validatorProposalAcks map[common.Address]*ProposalAckDetails
	validatorPrecommits   map[common.Address]*PreCommitDetails
	validatorCommits      map[common.Address]*CommitDetails
	validatorsDepositMap  map[common.Address]*big.Int
	initTime              time.Time

	selfKnownTransactions map[common.Hash]bool

	selfProposed       bool
	selfProposalPacket *eth.ConsensusPacket
	selfProposedTime   time.Time

	selfAckd                bool
	selfAckPacket           *eth.ConsensusPacket
	selfAckProposalVoteType VoteType

	selfPrecommited     bool
	selfPrecommitPacket *eth.ConsensusPacket
	precommitInitTime   time.Time

	selfCommited     bool
	selfCommitPacket *eth.ConsensusPacket

	proposer common.Address

	newRoundReason NewRoundReason
}

type BlockStateDetails struct {
	filteredValidatorsDepositMap      map[common.Address]*big.Int
	origValidators                    map[common.Address]*big.Int
	origValidatorDetailsMap           map[common.Address]*ValidatorDetailsV2
	validatorDetailsMap               *map[common.Address]*ValidatorDetailsV2
	totalBlockDepositValue            *big.Int
	blockMinWeightedProposalsRequired *big.Int
	initTime                          time.Time
	blockRoundMap                     map[byte]*BlockRoundDetails
	currentRound                      byte
	parentHash                        common.Hash
	highestProposalRoundSeen          byte
	consensusContext                  common.Hash
	preFilterValidatorCount           int
	skipValidation                    bool
	blocksSkippedValidation           uint64

	//stats
	proposalTime    int64
	ackProposalTime int64
	precommitTime   int64
	commitTime      int64
	blockNumber     uint64

	roundProposers         map[byte]common.Address
	nilVoteProposalHashes  map[byte]common.Hash
	nilVotePrecommitHashes map[byte]common.Hash

	blockProposerV2Traces []*backupmanager.BlockProposerV2RoundTrace
}

type ProposalDetails struct {
	Txns      []common.Hash `json:"Txns" gencodec:"required"`
	Round     byte          `json:"Round" gencodec:"required"`
	BlockTime uint64        `json:"BlockTime" gencodec:"required"` //Is only valid for blocks divisible by 256. Only hour and minute should be set, rest should be zero.
}

type ProposalAckDetails struct {
	ProposalHash        common.Hash `json:"PrecommitHash" gencodec:"required"`
	ProposalAckVoteType VoteType    `json:"VoteType" gencodec:"required"`
	Round               byte        `json:"Round" gencodec:"required"`
}

type PreCommitDetails struct {
	PrecommitHash common.Hash `json:"PrecommitHash" gencodec:"required"` //Hash of txns + ProposalAckVoteType
	Round         byte        `json:"Round" gencodec:"required"`
}

type CommitDetails struct {
	CommitHash common.Hash `json:"CommitHash" gencodec:"required"` //Hash of txns + ProposalAckVoteType
	Round      byte        `json:"Round" gencodec:"required"`
}

type RequestConsensusPacketDetails struct {
	RequestProposal       bool             `json:"RequestProposal" gencodec:"required"`
	ValidatorProposalAcks []common.Address `json:"ValidatorProposalAcks" gencodec:"required"`
	ValidatorPrecommits   []common.Address `json:"ValidatorPrecommits" gencodec:"required"`
	ValidatorCommits      []common.Address `json:"ValidatorCommits" gencodec:"required"`
	Round                 byte             `json:"Round" gencodec:"required"`
}

func GetTimeStatBucket(state string, ms int64) string {
	key := state + "-"
	if ms < 1000 {
		return key + "-0s-to-1s"
	} else if ms > 1000 && ms < 5000 {
		return key + "-1s-to-5s"
	} else if ms > 1000 && ms < 10000 {
		return key + "-5s-to-10s"
	} else if ms > 10000 && ms < 30000 {
		return key + "-10s-to-30s"
	} else {
		return key + "-30s+"
	}
}

func NewConsensusPacketHandler() *ConsensusHandler {
	minValOverride := defaults.GetMinValidatorsOverride()
	if minValOverride > 0 {
		MIN_VALIDATORS = minValOverride
		log.Warn("MIN_VALIDATORS override", "value", minValOverride)
	}

	timeStatMap := make(map[string]int)

	timeStatMap[PROPOSAL_KEY_PREFIX+"-0s-to-1s"] = 0
	timeStatMap[PROPOSAL_KEY_PREFIX+"-1s-to-5s"] = 0
	timeStatMap[PROPOSAL_KEY_PREFIX+"-5s-to-10s"] = 0
	timeStatMap[PROPOSAL_KEY_PREFIX+"-10s-to-30s"] = 0
	timeStatMap[PROPOSAL_KEY_PREFIX+"-30s+"] = 0

	timeStatMap[ACK_PROPOSAL_KEY_PREFIX+"-0s-to-1s"] = 0
	timeStatMap[ACK_PROPOSAL_KEY_PREFIX+"-1s-to-5s"] = 0
	timeStatMap[ACK_PROPOSAL_KEY_PREFIX+"-5s-to-10s"] = 0
	timeStatMap[ACK_PROPOSAL_KEY_PREFIX+"-10s-to-30s"] = 0
	timeStatMap[ACK_PROPOSAL_KEY_PREFIX+"-30s+"] = 0

	timeStatMap[PRECOMMIT_KEY_PREFIX+"-0s-to-1s"] = 0
	timeStatMap[PRECOMMIT_KEY_PREFIX+"-1s-to-5s"] = 0
	timeStatMap[PRECOMMIT_KEY_PREFIX+"-5s-to-10s"] = 0
	timeStatMap[PRECOMMIT_KEY_PREFIX+"-10s-to-30s"] = 0
	timeStatMap[PRECOMMIT_KEY_PREFIX+"-30s+"] = 0

	timeStatMap[COMMIT_KEY_PREFIX+"-0s-to-1s"] = 0
	timeStatMap[COMMIT_KEY_PREFIX+"-1s-to-5s"] = 0
	timeStatMap[COMMIT_KEY_PREFIX+"-5s-to-10s"] = 0
	timeStatMap[COMMIT_KEY_PREFIX+"-10s-to-30s"] = 0
	timeStatMap[COMMIT_KEY_PREFIX+"-30s+"] = 0

	timeStatMap[TOTAL_KEY_PREFIX+"-0s-to-1s"] = 0
	timeStatMap[TOTAL_KEY_PREFIX+"-1s-to-5s"] = 0
	timeStatMap[TOTAL_KEY_PREFIX+"-5s-to-10s"] = 0
	timeStatMap[TOTAL_KEY_PREFIX+"-10s-to-30s"] = 0
	timeStatMap[TOTAL_KEY_PREFIX+"-30s+"] = 0

	isConsensusRelay := defaults.IsConsensusRelay()

	cph := &ConsensusHandler{
		blockStateDetailsMap:               make(map[common.Hash]*BlockStateDetails),
		outOfOrderPacketsMap:               make(map[common.Hash]map[common.Hash]*OutOfOrderPacket),
		outOfOrderPacketMapLastCleanupTime: time.Now(),
		timeStatMap:                        timeStatMap,
	}

	cph.peerHandler = NewPeerHandler(isConsensusRelay, cph.GetLatestBlockNumber)

	return cph
}

func (cph *ConsensusHandler) SetValidatorsFunction(getValidatorsFn GetValidatorsFn) {
	cph.getValidatorsFn = getValidatorsFn
}

func (cph *ConsensusHandler) SetListValidatorsFunction(listValidatorsFn ListValidatorsAsMapFn) {
	cph.listValidatorsFn = listValidatorsFn
}

func (cph *ConsensusHandler) SetTransactionsFunction(doesFinalizedTransactionExistFn DoesFinalizedTransactionExistFn) {
	cph.doesFinalizedTransactionExistFn = doesFinalizedTransactionExistFn
}

func (cph *ConsensusHandler) isValidator(parentHash common.Hash) (bool, error) {
	cph.outerPacketLock.Lock()
	defer cph.outerPacketLock.Unlock()

	blockStateDetails, ok := cph.blockStateDetailsMap[parentHash]
	if ok == false {
		return false, errors.New("block hash not found")
	}

	_, found := blockStateDetails.filteredValidatorsDepositMap[cph.account.Address]
	return found, nil
}

func getOfflineValidatorDepositAfterPenalty(valDetails *ValidatorDetailsV2, currentBlockNumber uint64, depositValue *big.Int) *big.Int {
	if currentBlockNumber < defaults.DefaultConfig.PosConfig.OfflineValidatorV4StartBlock || valDetails.NilBlockCount.Uint64() <= 2 {
		return depositValue
	}
	penaltyPercent := int64(valDetails.NilBlockCount.Uint64() * 2)
	if penaltyPercent >= 100 {
		return big.NewInt(0)
	}

	penalty := common.SafeRelativePercentageBigInt(big.NewInt(penaltyPercent), depositValue)
	newDepositValue := common.SafeSubBigIntNonNegative(depositValue, penalty)
	log.Debug("getOfflineValidatorDepositAfterPenalty", "val", valDetails.Validator, "penalty", penalty, "penaltyPercent", penaltyPercent,
		"NilBlockCount", valDetails.NilBlockCount.Uint64(), "newDepositValue", newDepositValue)
	return newDepositValue
}

func copyValidatorDetailsV2(v *ValidatorDetailsV2) *ValidatorDetailsV2 {
	if v == nil {
		return nil
	}
	cpInt := func(b *big.Int) *big.Int {
		if b == nil {
			return nil
		}
		return new(big.Int).Set(b)
	}
	return &ValidatorDetailsV2{
		Depositor:          v.Depositor,
		Validator:          v.Validator,
		Balance:            cpInt(v.Balance),
		NetBalance:         cpInt(v.NetBalance),
		BlockRewards:       cpInt(v.BlockRewards),
		Slashings:          cpInt(v.Slashings),
		IsValidationPaused: v.IsValidationPaused,
		WithdrawalBlock:    cpInt(v.WithdrawalBlock),
		WithdrawalAmount:   cpInt(v.WithdrawalAmount),
		LastNiLBlock:       cpInt(v.LastNiLBlock),
		NilBlockCount:      cpInt(v.NilBlockCount),
	}
}

func (cph *ConsensusHandler) initializeBlockStateIfRequired(parentHash common.Hash, blockNumber uint64) error {
	_, ok := cph.blockStateDetailsMap[parentHash]

	if ok == true {
		return nil
	}

	if TestHookCheck(blockNumber) != nil {
		return errors.New("TestHookCheck fail")
	}

	cph.blockStateDetailsMap[parentHash] = &BlockStateDetails{
		blockRoundMap:                make(map[byte]*BlockRoundDetails),
		filteredValidatorsDepositMap: make(map[common.Address]*big.Int),
		initTime:                     time.Now(),
		parentHash:                   parentHash,
		highestProposalRoundSeen:     0,
		blockNumber:                  blockNumber,
	}
	blockStateDetails := cph.blockStateDetailsMap[parentHash]
	cph.lastRequestConsensusDataTime = time.Now()

	preparedData, err := PrepareConsensusData(parentHash, blockNumber, cph.getValidatorsFn, cph.getBlockConsensusContext, cph.listValidatorsFn, parentHash)
	if err != nil {
		log.Error("PrepareConsensusData", "err", err)
		delete(cph.blockStateDetailsMap, parentHash)
		return err
	}

	blockStateDetails.consensusContext = preparedData.ConsensusContext
	blockStateDetails.preFilterValidatorCount = preparedData.PreFilterValidatorCount

	blockStateDetails.origValidators = make(map[common.Address]*big.Int, len(preparedData.ValidatorsDepositMap))
	for addr, dep := range preparedData.ValidatorsDepositMap {
		if dep != nil {
			blockStateDetails.origValidators[addr] = new(big.Int).Set(dep)
		}
	}
	blockStateDetails.origValidatorDetailsMap = preparedData.OrigValidatorDetailsMap

	_, isValPresentPreFilter := preparedData.ValidatorsDepositMap[cph.account.Address]

	preparedState := preparedData.Prepared
	blockStateDetails.totalBlockDepositValue = preparedState.TotalBlockDepositValue
	blockStateDetails.blockMinWeightedProposalsRequired = preparedState.MinDepositRequired
	blockStateDetails.filteredValidatorsDepositMap = preparedState.FilteredValidatorsDepositMap
	if blockNumber >= defaults.DefaultConfig.PosConfig.BLOCK_PROPOSER_NIL_BLOCK_START_BLOCK {
		blockStateDetails.validatorDetailsMap = &preparedState.ValidatorDetailsMap
	}

	if len(preparedState.RoundProposers) != int(MAX_ROUND) ||
		len(preparedState.NilVoteProposalHashes) != int(MAX_ROUND) ||
		len(preparedState.NilVotePrecommitHashes) != int(MAX_ROUND) {
		delete(cph.blockStateDetailsMap, parentHash)
		return errors.New("PrepareConsensusData invalid precomputed round maps")
	}
	blockStateDetails.roundProposers = make(map[byte]common.Address, len(preparedState.RoundProposers))
	for r, p := range preparedState.RoundProposers {
		blockStateDetails.roundProposers[r] = p
	}
	blockStateDetails.nilVoteProposalHashes = make(map[byte]common.Hash, len(preparedState.NilVoteProposalHashes))
	for r, h := range preparedState.NilVoteProposalHashes {
		blockStateDetails.nilVoteProposalHashes[r] = h
	}
	blockStateDetails.nilVotePrecommitHashes = make(map[byte]common.Hash, len(preparedState.NilVotePrecommitHashes))
	for r, h := range preparedState.NilVotePrecommitHashes {
		blockStateDetails.nilVotePrecommitHashes[r] = h
	}

	if preparedState.BlockProposerV2Traces != nil {
		blockStateDetails.blockProposerV2Traces = make([]*backupmanager.BlockProposerV2RoundTrace, len(preparedState.BlockProposerV2Traces))
		copy(blockStateDetails.blockProposerV2Traces, preparedState.BlockProposerV2Traces)
	}

	_, ok = blockStateDetails.filteredValidatorsDepositMap[cph.account.Address]
	if ok == false {
		blockStateDetails.skipValidation = true
		if isValPresentPreFilter {
			blockStateDetails.blocksSkippedValidation = blockStateDetails.blocksSkippedValidation + 1 //don't have to update in else
			log.Debug("Not selected as a validator in this block.")
		} else {
			log.Info("Not found to be a validator in this block. This is normal if your node hasn't yet downloaded all the blocks or if your validator is under offline penalty or validation is paused.",
				"blockNumber", blockNumber, "validator address", cph.account.Address)
		}
	}

	cph.blockStateDetailsMap[parentHash] = blockStateDetails
	cph.currentParentHash = parentHash

	log.Debug("blockStateDetails", "totalBlockDepositValue", blockStateDetails.totalBlockDepositValue,
		"blockMinWeightedProposalsRequired", blockStateDetails.blockMinWeightedProposalsRequired, "consensusContext", blockStateDetails.consensusContext)

	err = cph.initializeNewBlockRound(NEW_ROUND_REASON_START)
	if err != nil {
		delete(cph.blockStateDetailsMap, parentHash)
		return errors.New("min block deposit not met")
	}

	cph.peerHandler.SetCurrentParentHash(parentHash, blockNumber)

	return cph.SaveHash(parentHash)
}

func (cph *ConsensusHandler) initializeNewBlockRound(newRoundReason NewRoundReason) error {
	blockStateDetails := cph.blockStateDetailsMap[cph.currentParentHash]

	blockRoundDetails := &BlockRoundDetails{
		Round:                 blockStateDetails.currentRound + 1,
		state:                 BLOCK_STATE_WAITING_FOR_PROPOSAL,
		validatorProposalAcks: make(map[common.Address]*ProposalAckDetails),
		validatorPrecommits:   make(map[common.Address]*PreCommitDetails),
		validatorCommits:      make(map[common.Address]*CommitDetails),
		selfProposed:          false,
		selfAckd:              false,
		selfPrecommited:       false,
		initTime:              time.Now(),
		proposalAckPackets:    make(map[common.Address]*eth.ConsensusPacket),
		precommitPackets:      make(map[common.Address]*eth.ConsensusPacket),
		commitPackets:         make(map[common.Address]*eth.ConsensusPacket),
		selfKnownTransactions: make(map[common.Hash]bool),
		newRoundReason:        newRoundReason,
	}

	if blockRoundDetails.Round > 1 {
		log.Debug("initializeNewBlockRound", "currentRound", blockStateDetails.currentRound, "Address", cph.account.Address)
	}

	proposer, err := lookupRoundProposer(blockStateDetails.roundProposers, blockRoundDetails.Round)
	if err != nil {
		return err
	}

	blockRoundDetails.proposer = proposer
	blockStateDetails.blockRoundMap[blockRoundDetails.Round] = blockRoundDetails
	blockStateDetails.currentRound = blockRoundDetails.Round

	cph.blockStateDetailsMap[cph.currentParentHash] = blockStateDetails

	return nil
}

func (cph *ConsensusHandler) isBlockProposer(parentHash common.Hash, filteredValidatorDepositMap *map[common.Address]*big.Int, round byte, blockStateDetails *BlockStateDetails) (bool, error) {
	blockProposer, err := lookupRoundProposer(blockStateDetails.roundProposers, round)

	if err != nil {
		log.Debug("isBlockProposer", "err", err)
		return false, err
	}
	return blockProposer.IsEqualTo(cph.account.Address), nil
}

func (cph *ConsensusHandler) HandleConsensusPacket(packet *eth.ConsensusPacket, fromPeerId string) error {
	log.Trace("HandleConsensusPacket", "ParentHash", packet.ParentHash, "fromPeerId", fromPeerId)
	cph.outerPacketLock.Lock()
	defer cph.outerPacketLock.Unlock()

	if packet == nil || packet.Signature == nil || packet.ConsensusData == nil || len(packet.Signature) == 0 || len(packet.ConsensusData) == 0 {
		log.Debug("HandleConsensusPacket nil", "fromPeerId", fromPeerId)
		return errors.New("invalid packet, nil data")
	}

	if cph.signFn == nil {
		return nil
	}

	if cph.initialized == false || HasExceededTimeThreshold(cph.initTime, STARTUP_DELAY_MS) == false {
		log.Debug("received consensus packet, but consensus is not ready yet")
		cph.peerHandler.HandleConsensusPacket(packet, fromPeerId)
		return nil
	}

	cph.LogIncomingPacketStats()
	err := cph.processPacket(packet, cph.latestBlockNumber)
	if errors.Is(err, OutOfOrderPackerErr) {
		pkt := eth.NewConsensusPacket(packet)
		packetMap, ok := cph.outOfOrderPacketsMap[packet.ParentHash]
		if ok == false {
			cph.outOfOrderPacketsMap[packet.ParentHash] = make(map[common.Hash]*OutOfOrderPacket)
		}
		packetMap = cph.outOfOrderPacketsMap[packet.ParentHash]
		_, ok = packetMap[pkt.Hash()]
		if ok == true {
			return nil
		}
		oooPacket := &OutOfOrderPacket{
			ReceivedTime: time.Now(),
			Packet:       &pkt,
		}
		packetMap[pkt.Hash()] = oooPacket
		cph.outOfOrderPacketsMap[packet.ParentHash] = packetMap

		return nil
	}

	if err != nil {
		log.Debug("HandleConsensusPacket error", "err", err, "fromPeerId", fromPeerId)
	} else {
		err = cph.peerHandler.HandleConsensusPacket(packet, fromPeerId)
		if err != nil {
			log.Debug("HandleConsensusPacket peerHandler", "error", err, "fromPeerId", fromPeerId)
			return err
		}
	}

	if errors.Is(err, UnknownParentHashErr) {
		return nil
	}

	return nil
}

func shouldSignFull(blockNumber uint64) bool {
	if blockNumber >= defaults.DefaultConfig.PosConfig.FULL_SIGN_PROPOSAL_CUTOFF_BLOCK && blockNumber%defaults.DefaultConfig.PosConfig.FULL_SIGN_PROPOSAL_FREQUENCY_BLOCKS == 0 {
		return true
	}
	if defaults.IsCryptoBreakglassMode(blockNumber) {
		return true
	}
	if defaults.IsValidatorBreakglassMode(blockNumber) {
		return true
	}
	return false
}

func (cph *ConsensusHandler) processPacket(packet *eth.ConsensusPacket, blockNumber uint64) error {
	// Require minimum hybrid PQC signature length (NIST PQC in hybrid mode).
	if packet == nil || packet.ConsensusData == nil || len(packet.ConsensusData) < 1 || packet.Signature == nil || len(packet.Signature) < hybrideds.CRYPTO_SIGNATURE_BYTES { //packet signature is pubKey + signature, hence this check is valid for all schemes
		log.Debug("processPacket nil")
		return errors.New("nil packet")
	}

	var startIndex int
	if packet.ConsensusData[0] >= MinConsensusNetworkProtocolVersion {
		startIndex = 2
	} else {
		startIndex = 1
	}
	if len(packet.ConsensusData) < startIndex {
		log.Debug("processPacket consensus data too short", "len", len(packet.ConsensusData), "startIndex", startIndex)
		return errors.New("invalid packet, consensus data too short")
	}

	packetType := ConsensusPacketType(packet.ConsensusData[startIndex-1])

	dataToVerify := append(packet.ParentHash.Bytes(), packet.ConsensusData...)
	digestHash := crypto.Keccak256(dataToVerify)
	var pubKey *signaturealgorithm.PublicKey
	var err error
	sigAlg := cryptobase.GetSigAlgForValidation(blockNumber)

	isBreakGlass := defaults.IsCryptoBreakglassMode(blockNumber)
	if defaults.IsCryptoBreakglassMode(blockNumber) && len(packet.Signature) != sigAlg.SignatureWithPublicKeyLength() {
		return errors.New("invalid breakglass signature length")
	}

	// Validator breakglass: consensus messages only (transactions unaffected).
	if !isBreakGlass && defaults.IsValidatorBreakglassMode(blockNumber) {
		log.Debug("processPacket validator breakglass mode", "blockNumber", blockNumber)
		if len(packet.Signature) != sigAlg.SignatureWithPublicKeyLength() {
			return errors.New("invalid validator breakglass signature length")
		}
		isBreakGlass = true
	}

	if isBreakGlass || (packetType == CONSENSUS_PACKET_TYPE_PROPOSE_BLOCK && len(packet.Signature) != sigAlg.SignatureWithPublicKeyLength()) { //for verify, it is ok not to check the blockNumber for full
		log.Debug("processPacket shouldSignFull", "sigAlg", sigAlg.SignatureName(), "IsCryptoBreakglassMode", isBreakGlass,
			"len(packet.Signature)", len(packet.Signature), "sigAlg.SignatureWithPublicKeyLength()", sigAlg.SignatureWithPublicKeyLength(), "name", sigAlg.SignatureName())

		var signContext []byte
		if blockNumber < defaults.DefaultConfig.PosConfig.SigAlgSwitchBlock {
			signContext = FULL_SIGN_CONTEXT
		} else {
			signContext = FULL_SIGN_CONTEXT_V2
		}
		pubKey, err = sigAlg.PublicKeyFromSignatureWithContext(digestHash, packet.Signature, signContext)
		if err != nil {
			log.Debug("processPacket invalid 1")
			return InvalidPacketErr
		}
		if sigAlg.VerifyWithContext(pubKey.PubData, digestHash, packet.Signature, signContext) == false {
			return InvalidPacketErr
		}
	} else {
		pubKey, err = sigAlg.PublicKeyFromSignature(digestHash, packet.Signature)
		if err != nil {
			log.Debug("processPacket invalid 2")
			return InvalidPacketErr
		}

		if sigAlg.Verify(pubKey.PubData, digestHash, packet.Signature) == false {
			log.Debug("processPacket invalid 3")
			return InvalidPacketErr
		}
	}

	validator, err := sigAlg.PublicKeyToAddress(pubKey)
	if err != nil {
		log.Debug("processPacket invalid 4")
		return InvalidPacketErr
	}

	log.Debug("processPacket", "validator", validator, "packetType", packetType)
	if packetType == CONSENSUS_PACKET_TYPE_PROPOSE_BLOCK {
		return cph.handleProposeBlockPacket(validator, packet, false)
	} else if packetType == CONSENSUS_PACKET_TYPE_ACK_BLOCK_PROPOSAL {
		return cph.handleAckBlockProposalPacket(validator, packet)
	} else if packetType == CONSENSUS_PACKET_TYPE_PRECOMMIT_BLOCK {
		return cph.handlePrecommitPacket(validator, packet, false)
	} else if packetType == CONSENSUS_PACKET_TYPE_COMMIT_BLOCK {
		return cph.handleCommitPacket(validator, packet, false)
	} else if cph.GetLatestBlockNumber() >= defaults.DefaultConfig.PosConfig.PACKET_PROTOCOL_START_BLOCK && packetType >= CONSENSUS_PACKET_TYPE_CAPABILITY {
		return nil
	}

	log.Debug("processPacket unknown packet type")
	return errors.New("unknown packet type")
}

func (cph *ConsensusHandler) processOutOfOrderPackets(parentHash common.Hash, blockNumber uint64) error {
	packetMap, ok := cph.outOfOrderPacketsMap[parentHash]
	if !ok {
		return nil
	}

	var processedHashes []common.Hash
	for pktHash, pkt := range packetMap {
		if pkt.Packet.ParentHash.IsEqualTo(parentHash) {
			err := cph.processPacket(pkt.Packet, blockNumber)
			if err != nil {
				log.Debug("processOutOfOrderPackets A", "err", err)
				continue
			}
			processedHashes = append(processedHashes, pktHash)
		} else {
			log.Debug("processOutOfOrderPackets mismatch", "packet parentHash", pkt.Packet.ParentHash, "current parentHash", parentHash)
		}
	}
	for _, pktHash := range processedHashes {
		delete(packetMap, pktHash)
	}
	if len(packetMap) == 0 {
		delete(cph.outOfOrderPacketsMap, parentHash)
	} else {
		cph.outOfOrderPacketsMap[parentHash] = packetMap
	}

	if Elapsed(cph.outOfOrderPacketMapLastCleanupTime) < OOP_CLEANUP_TIME_MS {
		return nil
	}

	log.Debug("Cleaning up out of order packets")
	var prHashesToRemove []common.Hash
	for prHash, pktMap := range cph.outOfOrderPacketsMap {
		if prHash.IsEqualTo(parentHash) {
			continue
		}
		var keysToRemove []common.Hash
		for k, v := range pktMap {
			if Elapsed(v.ReceivedTime) >= OOP_PKT_CLEANUP_TIME_MS {
				keysToRemove = append(keysToRemove, k)
			}
		}
		for _, k := range keysToRemove {
			delete(pktMap, k)
		}
		if len(pktMap) == 0 {
			prHashesToRemove = append(prHashesToRemove, prHash)
		}
	}
	for _, prHash := range prHashesToRemove {
		delete(cph.outOfOrderPacketsMap, prHash)
	}
	cph.outOfOrderPacketMapLastCleanupTime = time.Now()

	return nil
}

func (cph *ConsensusHandler) getBlockRoundState(parentHash common.Hash, round byte) (blockRoundState BlockRoundState, voteType VoteType, voteCount int, err error) {
	cph.outerPacketLock.Lock()
	defer cph.outerPacketLock.Unlock()

	blockStateDetails, ok := cph.blockStateDetailsMap[parentHash]
	if ok == false {
		return BLOCK_STATE_UNKNOWN, 0, 0, nil
	}

	if round > blockStateDetails.currentRound || round == 0 {
		return BLOCK_STATE_UNKNOWN, 0, 0, nil
	}

	roundDetails := blockStateDetails.blockRoundMap[round]

	return roundDetails.state, roundDetails.blockVoteType, len(roundDetails.validatorProposalAcks), nil
}

func (cph *ConsensusHandler) getBlockConsensusData(parentHash common.Hash) (blockConsensusData *BlockConsensusData,
	blockAdditionalConsensusData *BlockAdditionalConsensusData, extendedDetails *backupmanager.BlockExtendedDetails, err error) {
	cph.outerPacketLock.Lock()
	defer cph.outerPacketLock.Unlock()

	blockStateDetails, ok := cph.blockStateDetailsMap[parentHash]
	if ok == false {
		return nil, nil, nil, errors.New("block doesn't exist")
	}

	if blockStateDetails.currentRound == 0 {
		return nil, nil, nil, errors.New("invalid block round")
	}

	blockRoundDetails := blockStateDetails.blockRoundMap[blockStateDetails.currentRound]

	if blockRoundDetails.state != BLOCK_STATE_RECEIVED_COMMITS {
		return nil, nil, nil, errors.New("block state not done commit yet")
	}

	if blockRoundDetails.blockVoteType != VOTE_TYPE_OK && blockRoundDetails.blockVoteType != VOTE_TYPE_NIL {
		log.Warn("getBlockConsensusData", "voteType", blockRoundDetails.blockVoteType)
		return nil, nil, nil, errors.New("getBlockConsensusData invalid vote type e")
	}

	blockConsensusData = &BlockConsensusData{
		VoteType:              blockRoundDetails.blockVoteType,
		SlashedBlockProposers: make([]common.Address, 0),
		Round:                 blockStateDetails.currentRound,
		SelectedTransactions:  make([]common.Hash, 0),
	}
	if blockConsensusData.VoteType == VOTE_TYPE_OK {
		blockConsensusData.BlockProposer.CopyFrom(blockRoundDetails.proposer)
		blockConsensusData.ProposalHash.CopyFrom(blockRoundDetails.proposalHash)
		blockConsensusData.BlockTime = blockRoundDetails.blockProposalDetails.BlockTime

		if blockRoundDetails.proposalTxns != nil {
			blockConsensusData.SelectedTransactions = make([]common.Hash, len(blockRoundDetails.proposalTxns))
			for i := 0; i < len(blockRoundDetails.proposalTxns); i++ {
				blockConsensusData.SelectedTransactions[i].CopyFrom(blockRoundDetails.proposalTxns[i])
			}
		}
	} else {
		blockConsensusData.BlockProposer.CopyFrom(ZERO_ADDRESS)
		nilProp, err := lookupNilVoteProposalHash(blockStateDetails.nilVoteProposalHashes, blockStateDetails.currentRound)
		if err != nil {
			return nil, nil, nil, err
		}
		blockConsensusData.ProposalHash.CopyFrom(nilProp)
		blockConsensusData.BlockTime = 0
	}

	blockConsensusData.PrecommitHash.CopyFrom(blockRoundDetails.precommitHash)

	blockAdditionalConsensusData = &BlockAdditionalConsensusData{
		InitTime: uint64(blockStateDetails.initTime.UnixNano() / int64(time.Millisecond)),
	}

	consensusPackets := make([]eth.ConsensusPacket, 0)

	for r := byte(1); r <= blockStateDetails.currentRound; r++ {
		roundPktCount := 0

		blockRoundDetails := blockStateDetails.blockRoundMap[r]
		if blockRoundDetails.proposalPacket != nil {
			consensusPackets = append(consensusPackets, eth.NewConsensusPacket(blockRoundDetails.proposalPacket))
			roundPktCount = roundPktCount + 1
		}

		for _, pkt := range blockRoundDetails.proposalAckPackets {
			consensusPackets = append(consensusPackets, eth.NewConsensusPacket(pkt))
		}
		for _, pkt := range blockRoundDetails.precommitPackets {
			consensusPackets = append(consensusPackets, eth.NewConsensusPacket(pkt))
		}
		for _, pkt := range blockRoundDetails.commitPackets {
			consensusPackets = append(consensusPackets, eth.NewConsensusPacket(pkt))
		}

		roundProposer, err := lookupRoundProposer(blockStateDetails.roundProposers, r)
		if err != nil {
			return nil, nil, nil, err
		}

		roundPktCount = roundPktCount + len(blockRoundDetails.proposalAckPackets) + len(blockRoundDetails.precommitPackets) + len(blockRoundDetails.commitPackets)
		if roundPktCount == 0 {
			log.Debug("consensusdata", "Address", cph.account.Address, "currentRound", blockStateDetails.currentRound, "r", r)
			return nil, nil, nil, errors.New("no consensus packets for round")
		}

		if blockConsensusData.VoteType == VOTE_TYPE_NIL {
			if r < MAX_ROUND { //since MAX_ROUND is by default NIL vote
				blockConsensusData.SlashedBlockProposers = append(blockConsensusData.SlashedBlockProposers, roundProposer)
			}
		} else {
			//if VoteType is VOTE_TYPE_OK, it means that all proposers less than currentRound will be NIL VOTED (except if only one round)
			if blockStateDetails.currentRound != byte(1) && r < blockStateDetails.currentRound {
				blockConsensusData.SlashedBlockProposers = append(blockConsensusData.SlashedBlockProposers, roundProposer)
			}
		}

		log.Debug("consensusdata", "Address", cph.account.Address, "currentRound", blockStateDetails.currentRound, "r", r, "roundPktCount", roundPktCount)
	}

	blockAdditionalConsensusData.ConsensusPackets = make([]eth.ConsensusPacket, len(consensusPackets))
	for i, packet := range consensusPackets {
		blockAdditionalConsensusData.ConsensusPackets[i] = eth.NewConsensusPacket(&packet)
	}

	preparedForInner := preparedConsensusStateFromBlockState(blockStateDetails)
	var blockExtendedDetails *backupmanager.BlockExtendedDetails
	if blockConsensusData.VoteType == VOTE_TYPE_NIL {
		blockExtendedDetails, err = VerifyBlockConsensusDataInner(nil, parentHash, blockConsensusData, blockAdditionalConsensusData,
			preparedForInner, blockStateDetails.blockNumber, blockStateDetails.consensusContext)
	} else {
		blockExtendedDetails, err = VerifyBlockConsensusDataInner(blockRoundDetails.proposalTxns, parentHash, blockConsensusData, blockAdditionalConsensusData,
			preparedForInner, blockStateDetails.blockNumber, blockStateDetails.consensusContext)
	}
	if blockExtendedDetails != nil {
		blockExtendedDetails.PreFilterValidatorCount = big.NewInt(int64(blockStateDetails.preFilterValidatorCount))
		blockExtendedDetails.PreparedConsensusState = preparedConsensusStateToBackup(preparedForInner)
		if blockStateDetails.blockProposerV2Traces != nil {
			blockExtendedDetails.BlockProposerV2Traces = make([]*backupmanager.BlockProposerV2RoundTrace, len(blockStateDetails.blockProposerV2Traces))
			copy(blockExtendedDetails.BlockProposerV2Traces, blockStateDetails.blockProposerV2Traces)
		}
	}

	if err != nil {
		return nil, nil, blockExtendedDetails, err
	}

	return blockConsensusData, blockAdditionalConsensusData, blockExtendedDetails, nil
}

func (cph *ConsensusHandler) getBlockRound(parentHash common.Hash, round byte) (blockRoundState *BlockRoundDetails, err error) {
	cph.outerPacketLock.Lock()
	defer cph.outerPacketLock.Unlock()

	blockStateDetails, ok := cph.blockStateDetailsMap[parentHash]
	if ok == false {
		return nil, nil
	}

	return blockStateDetails.blockRoundMap[round], nil
}

func (cph *ConsensusHandler) getBlockState(parentHash common.Hash) (blockRoundState BlockRoundState, round byte, err error) {
	cph.outerPacketLock.Lock()
	defer cph.outerPacketLock.Unlock()

	blockStateDetails, ok := cph.blockStateDetailsMap[parentHash]
	if ok == false {
		return BLOCK_STATE_UNKNOWN, 0, nil
	}
	if blockStateDetails == nil || blockStateDetails.blockRoundMap == nil || blockStateDetails.blockRoundMap[blockStateDetails.currentRound] == nil {
		return BLOCK_STATE_UNKNOWN, 0, nil
	}

	return blockStateDetails.blockRoundMap[blockStateDetails.currentRound].state, blockStateDetails.currentRound, nil
}

func (cph *ConsensusHandler) getBlockSelectedTransactions(parentHash common.Hash) (txns []common.Hash, err error) {
	cph.outerPacketLock.Lock()
	defer cph.outerPacketLock.Unlock()

	blockStateDetails, ok := cph.blockStateDetailsMap[parentHash]
	if ok == false {
		return nil, errors.New("block doesn't exist")
	}

	if blockStateDetails.currentRound == 0 {
		return nil, errors.New("invalid block round")
	}

	blockRoundDetails := blockStateDetails.blockRoundMap[blockStateDetails.currentRound]

	if blockRoundDetails.state != BLOCK_STATE_RECEIVED_COMMITS {
		return nil, errors.New("block state not done commit yet")
	}

	if blockRoundDetails.blockVoteType == VOTE_TYPE_NIL {
		return nil, nil
	} else {
		txns = make([]common.Hash, len(blockRoundDetails.proposalTxns))
		for i := 0; i < len(blockRoundDetails.proposalTxns); i++ {
			txns[i].CopyFrom(blockRoundDetails.proposalTxns[i])
		}

		return txns, nil
	}
}

func (cph *ConsensusHandler) getBlockVote(parentHash common.Hash) (VoteType, error) {
	cph.outerPacketLock.Lock()
	defer cph.outerPacketLock.Unlock()

	blockStateDetails, ok := cph.blockStateDetailsMap[parentHash]
	if ok == false {
		return VOTE_TYPE_NIL, nil
	}

	blockRoundDetails := blockStateDetails.blockRoundMap[blockStateDetails.currentRound]

	return blockRoundDetails.selfAckProposalVoteType, nil
}

func GetCombinedTxnHash(parentHash common.Hash, round byte, txns []common.Hash) common.Hash {
	var txnList []common.Hash
	txnList = make([]common.Hash, len(txns))
	for i := 0; i < len(txns); i++ {
		txnList[i].CopyFrom(txns[i])
	}

	sort.Slice(txnList, func(i, j int) bool {
		return bytes.Compare(txnList[i].Bytes(), txnList[j].Bytes()) == -1
	})

	var data []byte
	data = make([]byte, 0)
	for _, txn := range txnList {
		data = append(data, txn.Bytes()...)
	}

	hash := crypto.Keccak256Hash(data, parentHash.Bytes(), []byte{round})
	log.Debug("GetCombinedTxnHash", "parentHash", parentHash, "round", round, "txn count", len(txns), "hash", hash)
	return hash
}

func GetCombinedTxnHashWithTime(parentHash common.Hash, round byte, txns []common.Hash, proposedBlockTime uint64) common.Hash {
	var txnList []common.Hash
	txnList = make([]common.Hash, len(txns))
	for i := 0; i < len(txns); i++ {
		txnList[i].CopyFrom(txns[i])
	}

	sort.Slice(txnList, func(i, j int) bool {
		return bytes.Compare(txnList[i].Bytes(), txnList[j].Bytes()) == -1
	})

	var data []byte
	data = make([]byte, 0)
	for _, txn := range txnList {
		data = append(data, txn.Bytes()...)
	}

	hash := crypto.Keccak256Hash(data, parentHash.Bytes(), []byte{round}, common.Uint64ToBytes(proposedBlockTime))
	log.Debug("GetCombinedTxnHash", "parentHash", parentHash, "round", round, "txn count", len(txns), "proposedBlockTime", proposedBlockTime, "hash", hash)
	return hash
}

func (cph *ConsensusHandler) handleProposeBlockPacket(validator common.Address, packet *eth.ConsensusPacket, self bool) error {
	cph.innerPacketLock.Lock()
	defer cph.innerPacketLock.Unlock()

	log.Debug("validator proposal", "validator", validator, "self", cph.account.Address, "hash", packet.ParentHash)
	blockStateDetails, ok := cph.blockStateDetailsMap[packet.ParentHash]
	if ok == false {
		return UnknownParentHashErr
	}

	_, ok = blockStateDetails.filteredValidatorsDepositMap[cph.account.Address]
	if ok == false {
		return errors.New("not a validator in this block")
	}

	blockRoundDetails, ok := blockStateDetails.blockRoundMap[blockStateDetails.currentRound]
	if ok == false {
		return errors.New("invalid round")
	}

	var startIndex int
	if packet.ConsensusData[0] >= MinConsensusNetworkProtocolVersion {
		startIndex = 2
	} else {
		startIndex = 1
	}

	proposalDetails := ProposalDetails{}

	err := rlp.DecodeBytes(packet.ConsensusData[startIndex:], &proposalDetails)
	if err != nil {
		log.Debug("handleProposeTransactionsPacket8", "error", err)
		return err
	}

	if proposalDetails.Round != blockRoundDetails.Round {
		return OutOfOrderPackerErr
	}

	if blockRoundDetails.state >= BLOCK_STATE_WAITING_FOR_PROPOSAL_ACKS {
		log.Debug("handleProposeBlockPacket BLOCK_STATE_WAITING_FOR_PROPOSAL_ACKS")
		return OutOfOrderPackerErr
	}

	_, ok = blockStateDetails.filteredValidatorsDepositMap[validator]
	if ok == false {
		log.Debug("handleProposeTransactionsPacket6")
		return errors.New("invalid validator")
	}

	if blockRoundDetails.proposer.IsEqualTo(validator) == false {
		return errors.New("invalid proposer")
	}

	if VerifyBlockProposalTimeConsensus(blockStateDetails.blockNumber, proposalDetails.BlockTime) == false {
		return errors.New("block time validation failed, skipping packet")
	}

	if validator.IsEqualTo(cph.account.Address) == true && self == false {
		return errors.New("self packet from elsewhere")
	}

	if blockStateDetails.currentRound >= MAX_ROUND && len(proposalDetails.Txns) > 0 {
		return errors.New("unexpected transaction count when handling blockProposal")
	}

	var proposalHash common.Hash
	if blockStateDetails.blockNumber >= defaults.DefaultConfig.PosConfig.PROPOSAL_TIME_HASH_START_BLOCK {
		proposalHash = GetCombinedTxnHashWithTime(packet.ParentHash, proposalDetails.Round, proposalDetails.Txns, proposalDetails.BlockTime)
	} else {
		proposalHash = GetCombinedTxnHash(packet.ParentHash, proposalDetails.Round, proposalDetails.Txns)
	}

	if blockRoundDetails.proposalPacket != nil && proposalHash.IsEqualTo(blockRoundDetails.proposalHash) == false {
		return errors.New("invalid proposal hash")
	}

	blockRoundDetails.blockProposalDetails = &proposalDetails
	blockRoundDetails.proposalHash.CopyFrom(proposalHash)
	blockRoundDetails.proposalTxns = make([]common.Hash, len(proposalDetails.Txns))
	for i := 0; i < len(proposalDetails.Txns); i++ {
		exists, err := cph.doesFinalizedTransactionExistFn(proposalDetails.Txns[i])
		if err != nil {
			log.Debug("doesFinalizedTransactionExistFn", "err", err)
			return err
		}
		if exists {
			log.Debug("doesFinalizedTransactionExistFn true", proposalDetails.Txns[i].Hex())
			return errors.New("transaction already finalized")
		}
		blockRoundDetails.proposalTxns[i].CopyFrom(proposalDetails.Txns[i])
	}

	if self == false {
		//Find if any new transactions we don't know yet
		unknownTxns := make([]common.Hash, 0)
		for i := 0; i < len(proposalDetails.Txns); i++ {
			_, txnExists := blockRoundDetails.selfKnownTransactions[proposalDetails.Txns[i]]
			if txnExists == false {
				unknownTxns = append(unknownTxns, proposalDetails.Txns[i])
				log.Debug("handleProposeBlockPacket unknown", "txn", proposalDetails.Txns[i], "validator", validator)
			} else {
				log.Debug("known txn", "txn", proposalDetails.Txns[i], "validator", validator)
			}
		}
		if len(unknownTxns) > 0 {
			err = cph.p2pHandler.RequestTransactions(unknownTxns)
			if err != nil {
				log.Debug("RequestTransactions error", "err", err)
			}
		} else {
			blockRoundDetails.state = BLOCK_STATE_WAITING_FOR_PROPOSAL_ACKS
			blockStateDetails.proposalTime = Elapsed(blockStateDetails.initTime)
		}
	} else {
		blockStateDetails.proposalTime = Elapsed(blockStateDetails.initTime)
		blockRoundDetails.state = BLOCK_STATE_WAITING_FOR_PROPOSAL_ACKS
		blockRoundDetails.selfProposed = true
		blockRoundDetails.selfProposalPacket = packet
		blockRoundDetails.selfProposedTime = time.Now()
	}

	pkt := eth.NewConsensusPacket(packet)
	blockRoundDetails.proposalPacket = &pkt
	blockStateDetails.blockRoundMap[blockStateDetails.currentRound] = blockRoundDetails

	cph.blockStateDetailsMap[packet.ParentHash] = blockStateDetails

	return nil
}

func (cph *ConsensusHandler) handleAckBlockProposalPacket(validator common.Address, packet *eth.ConsensusPacket) error {
	cph.innerPacketLock.Lock()
	defer cph.innerPacketLock.Unlock()

	blockStateDetails, ok := cph.blockStateDetailsMap[packet.ParentHash]
	if ok == false {
		return UnknownParentHashErr
	}

	_, ok = blockStateDetails.filteredValidatorsDepositMap[cph.account.Address]
	if ok == false {
		return errors.New("not a validator in this block")
	}

	_, ok = blockStateDetails.filteredValidatorsDepositMap[validator]
	if ok == false {
		return errors.New("invalid validator")
	}

	blockRoundDetails, ok := blockStateDetails.blockRoundMap[blockStateDetails.currentRound]
	if ok == false {
		return errors.New("invalid round")
	}

	// Equivocation/duplicate handling for an existing ack from this validator is done
	// (gated) after the packet is decoded, just before it is stored below.

	var startIndex int
	if packet.ConsensusData[0] >= MinConsensusNetworkProtocolVersion {
		startIndex = 2
	} else {
		startIndex = 1
	}

	proposalAckDetails := &ProposalAckDetails{}

	err := rlp.DecodeBytes(packet.ConsensusData[startIndex:], proposalAckDetails)
	if err != nil {
		log.Debug("handleAckBlockProposalPacket err5", "err", err)
		return err
	}

	if proposalAckDetails.Round != blockStateDetails.currentRound {
		log.Debug("handleAckBlockProposalPacket", "Round", proposalAckDetails.Round, "currentRound", blockStateDetails.currentRound)
		if proposalAckDetails.Round > blockStateDetails.currentRound {
			blockStateDetails.highestProposalRoundSeen = proposalAckDetails.Round
			cph.blockStateDetailsMap[packet.ParentHash] = blockStateDetails
		}
		return OutOfOrderPackerErr
	}

	if proposalAckDetails.ProposalAckVoteType != VOTE_TYPE_OK && proposalAckDetails.ProposalAckVoteType != VOTE_TYPE_NIL {
		log.Debug("proposalAckDetails.ProposalAckVoteType", "ProposalAckVoteType", proposalAckDetails.ProposalAckVoteType)
		return errors.New("invalid vote type c")
	}

	if proposalAckDetails.Round >= MAX_ROUND && proposalAckDetails.ProposalAckVoteType != VOTE_TYPE_NIL {
		log.Debug("invalid vote type d", "validator", validator)
		return errors.New("invalid vote type, expected nil vote")
	}

	if blockRoundDetails.state == BLOCK_STATE_WAITING_FOR_PROPOSAL_ACKS || blockRoundDetails.state == BLOCK_STATE_WAITING_FOR_PRECOMMITS {
		log.Debug("handleAckBlockProposalPacket waiting")
	} else if blockRoundDetails.state == BLOCK_STATE_WAITING_FOR_PROPOSAL {
	} else if blockRoundDetails.state == BLOCK_STATE_WAITING_FOR_COMMITS {

	} else if blockRoundDetails.state == BLOCK_STATE_RECEIVED_COMMITS {
		return nil
	} else {
		log.Debug("handleAckBlockProposalPacket blockRoundDetails", "unexpected state", blockRoundDetails.state)
		return errors.New("invalid state")
	}

	// Gated: detect on-wire equivocation instead of silently overwriting a prior ack
	// from the same validator in this round. An identical re-broadcast is ignored.
	if defaults.IsConsensusMalleabilityV1(blockStateDetails.blockNumber) {
		if existing, ok := blockRoundDetails.validatorProposalAcks[validator]; ok {
			if existing.ProposalAckVoteType != proposalAckDetails.ProposalAckVoteType ||
				existing.ProposalHash.IsEqualTo(proposalAckDetails.ProposalHash) == false {
				return errors.New("validator equivocation: conflicting ack in same round")
			}
			return nil
		}
	}

	blockRoundDetails.validatorProposalAcks[validator] = proposalAckDetails

	pkt := eth.NewConsensusPacket(packet)
	blockRoundDetails.proposalAckPackets[validator] = &pkt
	blockStateDetails.blockRoundMap[blockStateDetails.currentRound] = blockRoundDetails

	cph.blockStateDetailsMap[packet.ParentHash] = blockStateDetails

	return nil
}

func parsePacketInternal(packet *eth.ConsensusPacket, blockNumber uint64, parseHybridSignature bool) (pacetType ConsensusPacketType, validator common.Address, startIndex int, hybridSig *hybridparser.HybridSignature, err error) {
	var sigAlg signaturealgorithm.SignatureAlgorithm
	if packet == nil || packet.ConsensusData == nil || len(packet.ConsensusData) < 1 || packet.Signature == nil || len(packet.Signature) < hybrideds.CRYPTO_SIGNATURE_BYTES { //packet signature is pubKey + signature, hence this check is valid for all schemes
		return 0, common.Address{}, 0, nil, errors.New("invalid packet")
	}
	dataToVerify := append(packet.ParentHash.Bytes(), packet.ConsensusData...)
	digestHash := crypto.Keccak256(dataToVerify)
	sigAlg = cryptobase.GetSigAlgForValidation(blockNumber)

	if packet.ConsensusData[0] >= MinConsensusNetworkProtocolVersion {
		startIndex = 2
	} else {
		startIndex = 1
	}
	if len(packet.ConsensusData) < startIndex {
		return 0, common.Address{}, 0, nil, errors.New("invalid packet, consensus data too short")
	}

	packetType := ConsensusPacketType(packet.ConsensusData[startIndex-1])

	isBreakGlass := defaults.IsCryptoBreakglassMode(blockNumber)
	if defaults.IsCryptoBreakglassMode(blockNumber) && len(packet.Signature) != sigAlg.SignatureWithPublicKeyLength() {
		return 0, common.Address{}, 0, nil, errors.New("invalid breakglass signature length")
	}

	// Validator breakglass: consensus messages only (transactions unaffected).
	if !isBreakGlass && defaults.IsValidatorBreakglassMode(blockNumber) {
		log.Debug("parsePacketInternal validator breakglass mode", "blockNumber", blockNumber)
		if len(packet.Signature) != sigAlg.SignatureWithPublicKeyLength() {
			return 0, common.Address{}, 0, nil, errors.New("invalid validator breakglass signature length")
		}
		isBreakGlass = true
	}

	if isBreakGlass || (packetType == CONSENSUS_PACKET_TYPE_PROPOSE_BLOCK && len(packet.Signature) != sigAlg.SignatureWithPublicKeyLength()) { //for verify, it is ok not to check the blockNumber for full
		log.Debug("parsePacketInternal shouldSignFull", "sigAlg", sigAlg.SignatureName(), "IsCryptoBreakglassMode", isBreakGlass,
			"len(packet.Signature)", len(packet.Signature), "sigAlg.SignatureWithPublicKeyLength()", sigAlg.SignatureWithPublicKeyLength(), "name", sigAlg.SignatureName())
		var signContext []byte
		if blockNumber < defaults.DefaultConfig.PosConfig.SigAlgSwitchBlock {
			signContext = FULL_SIGN_CONTEXT
		} else {
			signContext = FULL_SIGN_CONTEXT_V2
		}
		sig, pubKeyData, newDigestHash, err := sigAlg.PublicKeyAndSignatureFromCombinedSignatureWithContext(digestHash, packet.Signature, signContext)
		if err != nil {
			log.Debug("parsePacketInternal invalid 1")
			return 0, common.Address{}, 0, nil, InvalidPacketErr
		}

		if sigAlg.VerifyWithContext(pubKeyData, digestHash, packet.Signature, signContext) == false {
			log.Debug("parsePacketInternal invalid 2")
			return 0, common.Address{}, 0, nil, InvalidPacketErr
		}

		if parseHybridSignature {
			hybridSig, err = hybridparser.ParseHybrid(sig, pubKeyData, newDigestHash)
			if err != nil {
				log.Debug("parsePacketInternal invalid 3")
				return 0, common.Address{}, 0, nil, errors.New("error parsing hybrid signature a")
			}
		}

		validator, err = sigAlg.PublicKeyToAddress(&signaturealgorithm.PublicKey{PubData: pubKeyData})
		if err != nil {
			log.Debug("invalid 3", "err", err)
			return 0, common.Address{}, 0, nil, err
		}

	} else {
		pubKey, err := sigAlg.PublicKeyFromSignature(digestHash, packet.Signature)
		if err != nil {
			log.Debug("parsePacketInternal invalid 2")
			return 0, common.Address{}, 0, nil, InvalidPacketErr
		}

		if sigAlg.Verify(pubKey.PubData, digestHash, packet.Signature) == false {
			log.Debug("parsePacketInternal invalid 3")
			return 0, common.Address{}, 0, nil, InvalidPacketErr
		}

		if parseHybridSignature {
			sig, pubKeyData, err := sigAlg.PublicKeyAndSignatureFromCombinedSignature(digestHash, packet.Signature)
			if err != nil {
				log.Debug("parsePacketInternal invalid 2")
				return 0, common.Address{}, 0, nil, InvalidPacketErr
			}

			hybridSig, err = hybridparser.ParseHybrid(sig, pubKeyData, digestHash)
			if err != nil {
				log.Debug("parsePacketInternal invalid 3")
				return 0, common.Address{}, 0, nil, errors.New("error parsing hybrid signature b")
			}
		}

		validator, err = sigAlg.PublicKeyToAddress(pubKey)
		if err != nil {
			log.Debug("invalid 3", "err", err)
			return 0, common.Address{}, 0, nil, err
		}
	}

	return packetType, validator, startIndex, hybridSig, nil
}

func getHybridSig(packet *eth.ConsensusPacket, blockNumber uint64) (*hybridparser.HybridSignature, error) {
	_, _, _, hybridSig, err := parsePacketInternal(packet, blockNumber, true)
	return hybridSig, err
}

func parsePacket(packet *eth.ConsensusPacket, blockNumber uint64) (byte, common.Address, error) {
	packetType, validator, startIndex, _, err := parsePacketInternal(packet, blockNumber, false)
	if err != nil {
		return 0, ZERO_ADDRESS, err
	}

	if packetType == CONSENSUS_PACKET_TYPE_PROPOSE_BLOCK {
		details := ProposalDetails{}

		err := rlp.DecodeBytes(packet.ConsensusData[startIndex:], &details)
		if err != nil {
			log.Debug("invalid 4", "err", err)
			return 0, ZERO_ADDRESS, err
		}

		return details.Round, validator, nil
	} else if packetType == CONSENSUS_PACKET_TYPE_ACK_BLOCK_PROPOSAL {
		details := ProposalAckDetails{}

		err := rlp.DecodeBytes(packet.ConsensusData[startIndex:], &details)
		if err != nil {
			log.Debug("invalid 5", "err", err)
			return 0, ZERO_ADDRESS, err
		}

		return details.Round, validator, nil
	} else if packetType == CONSENSUS_PACKET_TYPE_PRECOMMIT_BLOCK {
		details := PreCommitDetails{}

		err := rlp.DecodeBytes(packet.ConsensusData[startIndex:], &details)
		if err != nil {
			log.Debug("invalid 6", "err", err)
			return 0, ZERO_ADDRESS, err
		}

		return details.Round, validator, nil
	} else if packetType == CONSENSUS_PACKET_TYPE_COMMIT_BLOCK {
		details := CommitDetails{}

		err := rlp.DecodeBytes(packet.ConsensusData[startIndex:], &details)
		if err != nil {
			log.Debug("invalid 7", "err", err)
			return 0, ZERO_ADDRESS, err
		}

		return details.Round, validator, nil
	}

	log.Debug("invalid 8", "err", err, "packetType", packetType)

	return 0, ZERO_ADDRESS, InvalidPacketErr
}

func (cph *ConsensusHandler) shouldMoveToNextRoundProposalAcks(parentHash common.Hash, blockNumber uint64) (bool, error) {
	blockStateDetails := cph.blockStateDetailsMap[parentHash]
	blockRoundDetails := blockStateDetails.blockRoundMap[blockStateDetails.currentRound]

	//Find validators in greater rounds
	valMap := make(map[common.Address]bool)
	pktMap, ok := cph.outOfOrderPacketsMap[parentHash]
	if ok {
		for _, pkt := range pktMap {
			if pkt.Packet.ParentHash.IsEqualTo(parentHash) {
				round, validator, err := parsePacket(pkt.Packet, blockNumber)
				if err != nil {
					log.Debug("parsePacket", "err", err)
					continue
				}
				if round <= blockStateDetails.currentRound {
					continue
				}
				valMap[validator] = true
				log.Debug("shouldMoveToNextRoundProposalAcks", "valInGreaterRound", validator)
			}
		}
	}

	totalGreaterRoundDepositCount := big.NewInt(0)
	currentRoundDepositSoFar := big.NewInt(0)
	for val, depositAmount := range blockStateDetails.filteredValidatorsDepositMap {
		_, ok := valMap[val]
		if ok == false {
			_, ok1 := blockRoundDetails.validatorProposalAcks[val]
			if ok1 == true {
				currentRoundDepositSoFar = common.SafeAddBigInt(depositAmount, currentRoundDepositSoFar)
				log.Debug("currentRoundDepositSoFar received packet", "val", val, "depositAmount", depositAmount, "currentRoundDepositSoFar", currentRoundDepositSoFar)
			} else {
				log.Debug("currentRoundDepositSoFar did not receive packet from validator", "val", val)
			}
		} else {
			totalGreaterRoundDepositCount = common.SafeAddBigInt(depositAmount, totalGreaterRoundDepositCount)
			log.Debug("totalGreaterRoundDepositCount", "val", val, "depositAmount", depositAmount, "totalGreaterRoundDepositCount", totalGreaterRoundDepositCount)
		}
	}

	if currentRoundDepositSoFar.Cmp(blockStateDetails.blockMinWeightedProposalsRequired) >= 0 {
		return false, nil
	}

	//If there are votes in greater rounds
	balanceDepositVotesRequiredCurrentRound := common.SafeSubBigIntNonNegative(blockStateDetails.blockMinWeightedProposalsRequired, currentRoundDepositSoFar)
	log.Debug("shouldMoveToNextRoundProposalAcks",
		"blockMinWeightedProposalsRequired", blockStateDetails.blockMinWeightedProposalsRequired,
		"balanceDepositVotesRequiredCurrentRound", balanceDepositVotesRequiredCurrentRound,
		"currentRoundDepositSoFar", currentRoundDepositSoFar,
		"totalGreaterRoundDepositCount", totalGreaterRoundDepositCount,
		"validatorProposalAcks count", len(blockRoundDetails.validatorProposalAcks),
		"self selfProposed", blockRoundDetails.selfProposed,
		"val", cph.account.Address)
	if totalGreaterRoundDepositCount.Cmp(balanceDepositVotesRequiredCurrentRound) >= 0 {
		return true, nil
	}

	return false, nil
}

// No nil checks, call only if nil has been checked already.
// Returns CONSENSUS_PACKET_TYPE_INVALID when the consensus data is too short to
// carry a packet type, so callers never index out of range on malformed input.
func getPacketType(packet *eth.ConsensusPacket) ConsensusPacketType {
	if len(packet.ConsensusData) == 0 {
		return CONSENSUS_PACKET_TYPE_INVALID
	}

	var startIndex int
	if packet.ConsensusData[0] >= MinConsensusNetworkProtocolVersion {
		startIndex = 2
	} else {
		startIndex = 1
	}
	if len(packet.ConsensusData) < startIndex {
		return CONSENSUS_PACKET_TYPE_INVALID
	}

	var packetType ConsensusPacketType
	packetType = ConsensusPacketType(packet.ConsensusData[startIndex-1])
	return packetType
}

func (cph *ConsensusHandler) shouldMoveToNextRoundPrecommit(parentHash common.Hash, blockNumber uint64) (bool, error) {
	blockStateDetails := cph.blockStateDetailsMap[parentHash]
	blockRoundDetails := blockStateDetails.blockRoundMap[blockStateDetails.currentRound]

	if HasExceededTimeThreshold(blockRoundDetails.precommitInitTime, int64(ACK_BLOCK_TIMEOUT_MS*int(blockRoundDetails.Round))) == false {
		log.Debug("shouldMoveToNextRoundPrecommit time not met", "blockRoundDetails.precommitInitTime", blockRoundDetails.precommitInitTime)
		return false, nil
	}

	//Find validators in greater rounds
	valMap := make(map[common.Address]bool)
	valCommitMap := make(map[common.Address]bool)
	pktMap, ok := cph.outOfOrderPacketsMap[parentHash]
	if ok {
		for _, pkt := range pktMap {
			if pkt.Packet.ParentHash.IsEqualTo(parentHash) {
				round, validator, err := parsePacket(pkt.Packet, blockNumber)
				if err != nil {
					log.Debug("parsePacket", "err", err)
					continue
				}
				packetType := getPacketType(pkt.Packet)
				if round == blockStateDetails.currentRound && packetType == CONSENSUS_PACKET_TYPE_COMMIT_BLOCK { //todo: check commitHash
					return false, nil //todo: verify percentage
				}
				if round <= blockStateDetails.currentRound {
					continue
				}
				valMap[validator] = true
				log.Debug("shouldMoveToNextRound", "valInGreaterRound", validator)
			}
		}
	}

	totalGreaterRoundDepositCount := big.NewInt(0)
	currentRoundDepositSoFar := big.NewInt(0)
	currentRoundCommitsDepositSoFar := big.NewInt(0)
	for val, depositAmount := range blockStateDetails.filteredValidatorsDepositMap {
		_, okCommit := valCommitMap[val] //bug: valCommitMap is never filled
		if okCommit {
			currentRoundCommitsDepositSoFar = common.SafeAddBigInt(depositAmount, currentRoundCommitsDepositSoFar)
			log.Debug("currentRoundCommitsDepositSoFar", "val", val, "depositAmount", depositAmount, "currentRoundCommitsDepositSoFar", currentRoundCommitsDepositSoFar)
			continue
		}

		_, ok := valMap[val]
		if ok == false {
			_, ok1 := blockRoundDetails.validatorPrecommits[val]
			if ok1 == true {
				currentRoundDepositSoFar = common.SafeAddBigInt(depositAmount, currentRoundDepositSoFar)
				log.Debug("currentRoundDepositSoFar", "val", val, "depositAmount", depositAmount, "currentRoundDepositSoFar", currentRoundDepositSoFar)
			} else {
				log.Debug("currentRoundDepositSoFar val no", "val", val)
			}
		} else {
			totalGreaterRoundDepositCount = common.SafeAddBigInt(depositAmount, totalGreaterRoundDepositCount)
			log.Debug("totalGreaterRoundDepositCount", "val", val, "depositAmount", depositAmount, "totalGreaterRoundDepositCount", totalGreaterRoundDepositCount)
		}
	}

	currentRoundDepositSoFar = common.SafeAddBigInt(currentRoundCommitsDepositSoFar, currentRoundDepositSoFar)
	if currentRoundDepositSoFar.Cmp(blockStateDetails.blockMinWeightedProposalsRequired) >= 0 {
		return false, nil
	}

	balanceDepositVotesRequiredCurrentRound := common.SafeSubBigIntNonNegative(blockStateDetails.blockMinWeightedProposalsRequired, currentRoundDepositSoFar)
	log.Debug("shouldMoveNextRound",
		"blockMinWeightedProposalsRequired", blockStateDetails.blockMinWeightedProposalsRequired,
		"balanceDepositVotesRequiredCurrentRound", balanceDepositVotesRequiredCurrentRound,
		"currentRoundDepositSoFar", currentRoundDepositSoFar,
		"totalGreaterRoundDepositCount", totalGreaterRoundDepositCount,
		"precommit count", len(blockRoundDetails.validatorPrecommits),
		"self precomitted", blockRoundDetails.selfPrecommited,
		"val", cph.account.Address)
	if totalGreaterRoundDepositCount.Cmp(balanceDepositVotesRequiredCurrentRound) >= 0 {
		return true, nil
	}

	return false, nil
}

func (cph *ConsensusHandler) handlePrecommitPacket(validator common.Address, packet *eth.ConsensusPacket, self bool) error {
	cph.innerPacketLock.Lock()
	defer cph.innerPacketLock.Unlock()

	blockStateDetails, ok := cph.blockStateDetailsMap[packet.ParentHash]
	if ok == false {
		return UnknownParentHashErr
	}

	_, ok = blockStateDetails.filteredValidatorsDepositMap[cph.account.Address]
	if ok == false {
		return errors.New("not a validator in this block")
	}

	blockRoundDetails, ok := blockStateDetails.blockRoundMap[blockStateDetails.currentRound]
	if ok == false {
		return errors.New("invalid round")
	}

	if blockRoundDetails.state != BLOCK_STATE_WAITING_FOR_PRECOMMITS {
		return OutOfOrderPackerErr
	}

	_, ok = blockStateDetails.filteredValidatorsDepositMap[validator]
	if ok == false {
		log.Debug("handleProposeTransactionsPacket6")
		return errors.New("invalid validator")
	}

	if validator.IsEqualTo(cph.account.Address) == true && self == false {
		return errors.New("self packet from elsewhere")
	}

	// Duplicate/equivocation handling for an existing precommit from this validator is
	// done (gated) after the packet is decoded, just before it is stored below.

	_, ok = blockRoundDetails.validatorProposalAcks[validator]
	if ok == false {
		log.Debug("did not receive proposal ack from validator")
	}

	var startIndex int
	if packet.ConsensusData[0] >= MinConsensusNetworkProtocolVersion {
		startIndex = 2
	} else {
		startIndex = 1
	}

	precommitDetails := &PreCommitDetails{}

	err := rlp.DecodeBytes(packet.ConsensusData[startIndex:], precommitDetails)
	if err != nil {
		log.Debug("handlePrecommitPacket err5", "error", err)
		return err
	}

	if precommitDetails.Round != blockStateDetails.currentRound {
		log.Debug("handlePrecommitPacket OutOfOrderPackerErr", "round", precommitDetails.Round, "currentRound", blockStateDetails.currentRound)
		return OutOfOrderPackerErr
	}

	if precommitDetails.PrecommitHash.IsEqualTo(blockRoundDetails.precommitHash) == false {
		log.Debug("precommit error", "incoming", precommitDetails.PrecommitHash, "expected", blockRoundDetails.precommitHash, "me", cph.account.Address, "validator", validator)
		return errors.New("invalid Precommit Hash")
	}

	// Gated: detect on-wire equivocation instead of silently overwriting a prior precommit
	// from the same validator in this round. An identical re-broadcast is ignored.
	if defaults.IsConsensusMalleabilityV1(blockStateDetails.blockNumber) {
		if existing, ok := blockRoundDetails.validatorPrecommits[validator]; ok {
			if existing.PrecommitHash.IsEqualTo(precommitDetails.PrecommitHash) == false {
				return errors.New("validator equivocation: conflicting precommit in same round")
			}
			return nil
		}
	}

	blockRoundDetails.validatorPrecommits[validator] = precommitDetails
	if self {
		blockRoundDetails.selfPrecommited = true
		blockRoundDetails.selfPrecommitPacket = packet
		log.Debug("self precomitted")
	}

	if blockRoundDetails.selfPrecommited {
		totalVotesDepositCount := big.NewInt(0)
		for val, _ := range blockRoundDetails.validatorPrecommits {
			totalVotesDepositCount = common.SafeAddBigInt(totalVotesDepositCount, blockStateDetails.filteredValidatorsDepositMap[val])
			log.Debug("Precommits", "validator", val, "deposit", blockStateDetails.filteredValidatorsDepositMap[val])
		}

		log.Debug("handlePrecommitPacket", "totalVotesDepositCount", totalVotesDepositCount, "blockMinWeightedProposalsRequired", blockStateDetails.blockMinWeightedProposalsRequired)
		if totalVotesDepositCount.Cmp(blockStateDetails.blockMinWeightedProposalsRequired) >= 0 {
			blockStateDetails.precommitTime = Elapsed(blockStateDetails.initTime)
			blockRoundDetails.state = BLOCK_STATE_WAITING_FOR_COMMITS
		}
	}

	pkt := eth.NewConsensusPacket(packet)
	blockRoundDetails.precommitPackets[validator] = &pkt

	blockStateDetails.blockRoundMap[blockStateDetails.currentRound] = blockRoundDetails
	cph.blockStateDetailsMap[packet.ParentHash] = blockStateDetails
	log.Debug("handlePrecommitPacket done", "ParentHash", packet.ParentHash)

	return nil
}

func (cph *ConsensusHandler) handleCommitPacket(validator common.Address, packet *eth.ConsensusPacket, self bool) error {
	cph.innerPacketLock.Lock()
	defer cph.innerPacketLock.Unlock()

	blockStateDetails, ok := cph.blockStateDetailsMap[packet.ParentHash]
	if ok == false {
		return UnknownParentHashErr
	}

	_, ok = blockStateDetails.filteredValidatorsDepositMap[cph.account.Address]
	if ok == false {
		return errors.New("not a validator in this block")
	}

	blockRoundDetails, ok := blockStateDetails.blockRoundMap[blockStateDetails.currentRound]
	if ok == false {
		return errors.New("invalid round")
	}

	if blockRoundDetails.state != BLOCK_STATE_WAITING_FOR_COMMITS {
		return OutOfOrderPackerErr
	}

	_, ok = blockStateDetails.filteredValidatorsDepositMap[validator]
	if ok == false {
		log.Debug("handleProposeTransactionsPacket6")
		return errors.New("invalid validator")
	}

	if validator.IsEqualTo(cph.account.Address) == true && self == false {
		return errors.New("self packet from elsewhere")
	}

	// Duplicate/equivocation handling for an existing commit from this validator is done
	// (gated) after the packet is decoded, just before it is stored below.

	_, ok = blockRoundDetails.validatorProposalAcks[validator]
	if ok == false {

	}

	var startIndex int
	if packet.ConsensusData[0] >= MinConsensusNetworkProtocolVersion {
		startIndex = 2
	} else {
		startIndex = 1
	}

	commitDetails := &CommitDetails{}

	err := rlp.DecodeBytes(packet.ConsensusData[startIndex:], commitDetails)
	if err != nil {
		log.Debug("handlePrecommitPacket err5", "err", err)
		return err
	}

	if commitDetails.Round != blockStateDetails.currentRound {
		return OutOfOrderPackerErr
	}

	var commitHash common.Hash
	commitHash.CopyFrom(crypto.Keccak256Hash(blockRoundDetails.precommitHash.Bytes()))
	if commitDetails.CommitHash.IsEqualTo(commitHash) == false { //PrecommitHash and commitHash should be the same
		return errors.New("invalid commit Hash")
	}

	// Gated: detect on-wire equivocation instead of silently overwriting a prior commit
	// from the same validator in this round. An identical re-broadcast is ignored.
	if defaults.IsConsensusMalleabilityV1(blockStateDetails.blockNumber) {
		if existing, ok := blockRoundDetails.validatorCommits[validator]; ok {
			if existing.CommitHash.IsEqualTo(commitDetails.CommitHash) == false {
				return errors.New("validator equivocation: conflicting commit in same round")
			}
			return nil
		}
	}

	blockRoundDetails.validatorCommits[validator] = commitDetails
	if self {
		blockRoundDetails.selfCommited = true
		blockRoundDetails.selfCommitPacket = packet
	}

	if blockRoundDetails.selfCommited {
		totalVotesDepositCount := big.NewInt(0)
		for val, _ := range blockRoundDetails.validatorCommits {
			totalVotesDepositCount = common.SafeAddBigInt(totalVotesDepositCount, blockStateDetails.filteredValidatorsDepositMap[val])
			log.Debug("Commits", "validator", val, "deposit", blockStateDetails.filteredValidatorsDepositMap[val])
		}

		log.Debug("handleCommitPacket", "totalVotesDepositCount", totalVotesDepositCount, "blockMinWeightedProposalsRequired", blockStateDetails.blockMinWeightedProposalsRequired)

		if totalVotesDepositCount.Cmp(blockStateDetails.blockMinWeightedProposalsRequired) >= 0 {
			if blockRoundDetails.blockVoteType == VOTE_TYPE_NIL {
				cph.nilVoteBlocks = cph.nilVoteBlocks + 1
			} else if blockRoundDetails.blockVoteType == VOTE_TYPE_OK {
				cph.okVoteBlocks = cph.okVoteBlocks + 1
				txnCountInBlock := uint64(len(blockRoundDetails.proposalTxns))
				cph.totalTransactions = cph.totalTransactions + txnCountInBlock
				if txnCountInBlock > cph.maxTransactionsInBlock {
					cph.maxTransactionsInBlock = txnCountInBlock
					cph.maxTransactionsBlockTime = Elapsed(blockStateDetails.initTime)
				}
			}
			blockStateDetails.commitTime = Elapsed(blockStateDetails.initTime)

			//stats
			cph.timeStatMap[GetTimeStatBucket(PROPOSAL_KEY_PREFIX, blockStateDetails.proposalTime)]++
			cph.timeStatMap[GetTimeStatBucket(ACK_PROPOSAL_KEY_PREFIX, blockStateDetails.ackProposalTime-blockStateDetails.proposalTime)]++
			cph.timeStatMap[GetTimeStatBucket(PRECOMMIT_KEY_PREFIX, blockStateDetails.precommitTime-blockStateDetails.ackProposalTime)]++
			cph.timeStatMap[GetTimeStatBucket(COMMIT_KEY_PREFIX, blockStateDetails.commitTime-blockStateDetails.precommitTime)]++
			cph.timeStatMap[GetTimeStatBucket(TOTAL_KEY_PREFIX, blockStateDetails.commitTime)]++

			log.Debug("BlockStats", "maxTxnsInBlock", cph.maxTransactionsInBlock, "totalTxns", cph.totalTransactions, "okBlocks", cph.okVoteBlocks, "nilBlocks", cph.nilVoteBlocks)
			for statKey, statVal := range cph.timeStatMap {
				if statVal > 0 {
					if blockStateDetails.blockNumber%25 == 0 {
						log.Info("TimeStatsBlockCount", "stat", statKey, "blocks", statVal)
					} else {
						log.Debug("TimeStatsBlockCount", "stat", statKey, "blocks", statVal)
					}
				}
			}

			blockRoundDetails.state = BLOCK_STATE_RECEIVED_COMMITS
		}
	}

	pkt := eth.NewConsensusPacket(packet)
	blockRoundDetails.commitPackets[validator] = &pkt

	blockStateDetails.blockRoundMap[blockStateDetails.currentRound] = blockRoundDetails
	cph.blockStateDetailsMap[packet.ParentHash] = blockStateDetails

	return nil
}

func HasExceededTimeThreshold(startTime time.Time, thresholdMs int64) bool {
	end := time.Now().UnixNano() / int64(time.Millisecond)
	start := startTime.UnixNano() / int64(time.Millisecond)
	diff := end - start
	if diff >= thresholdMs {
		return true
	} else {
		return false
	}
}

func Elapsed(startTime time.Time) int64 {
	end := time.Now().UnixNano() / int64(time.Millisecond)
	start := startTime.UnixNano() / int64(time.Millisecond)
	diff := end - start
	return diff
}

func GetBlockTimeGranularity(blockNumber uint64) int64 {
	if blockNumber >= defaults.DefaultConfig.PosConfig.GranularBlockTimeStartBlock {
		return defaults.DefaultConfig.PosConfig.BlockTimeGranularity
	}
	return 60
}

func GetProposalTime(blockNumber uint64) uint64 {
	if blockNumber == 1 || blockNumber%BLOCK_PERIOD_TIME_CHANGE == 0 || blockNumber >= defaults.DefaultConfig.PosConfig.BLOCK_TIME_ORIG_START_BLOCK {
		blockTime := int64(time.Now().UTC().Unix())
		g := GetBlockTimeGranularity(blockNumber)
		if blockTime%g != 0 {
			blockTime = blockTime - (blockTime % g)
		}

		return uint64(blockTime)
	} else {
		return 0
	}
}

func VerifyBlockProposalTimeConsensus(blockNumber uint64, proposedTime uint64) bool {
	if blockNumber == 1 || blockNumber%BLOCK_PERIOD_TIME_CHANGE == 0 || blockNumber >= defaults.DefaultConfig.PosConfig.BLOCK_TIME_ORIG_START_BLOCK {
		if proposedTime == 0 {
			log.Debug("VerifyBlockProposalTimeConsensus false case 1", "blockNumber", blockNumber, "proposedTime", proposedTime)
			return false
		}

		g := GetBlockTimeGranularity(blockNumber)
		tm := time.Unix(int64(proposedTime), 0)
		if int64(tm.Second())%g != 0 || tm.Nanosecond() != 0 { //No granularity finer than the allowed level (60s or 6s), to reduce ability to manipulate blockHash
			log.Debug("VerifyBlockProposalTimeConsensus false case 2", "blockNumber", blockNumber, "proposedTime", proposedTime)
			return false
		}
		currTimeVal := time.Now().UTC().Unix() //Note that packet may have arrived late. So, these comparisions are approximate.
		if currTimeVal%g != 0 {
			currTimeVal = currTimeVal - (currTimeVal % g)
		}
		currTime := time.Unix(currTimeVal, 0)

		if defaults.SkipProposalTimeDiffCheck() == false {
			if currTime.Before(tm) {
				difference := tm.Sub(currTime)
				if difference.Minutes() > ALLOWED_TIME_SKEW_MINUTES {
					log.Debug("VerifyBlockProposalTimeConsensus false case 3", "blockNumber", blockNumber, "proposedTime", proposedTime,
						"currTime", currTime, "currTimeVal", currTimeVal, "difference", difference)
					return false
				}
			} else if currTime.After(tm) {
				difference := currTime.Sub(tm)
				if difference.Minutes() > ALLOWED_TIME_SKEW_MINUTES {
					log.Debug("VerifyBlockProposalTimeConsensus false case 4", "blockNumber", blockNumber, "proposedTime", proposedTime,
						"currTime", currTime, "currTimeVal", currTimeVal, "difference", difference)
					return false
				}
			}
		}
	} else {
		if proposedTime != 0 {
			log.Debug("VerifyBlockProposalTimeConsensus false case 5", "blockNumber", blockNumber, "proposedTime", proposedTime)
			return false
		}
	}

	log.Debug("VerifyBlockProposalTimeConsensus ok", "blockNumber", blockNumber, "proposedTime", proposedTime)
	return true
}

func (cph *ConsensusHandler) proposeBlock(parentHash common.Hash, txns []common.Hash, blockNumber uint64) error {
	var packet *eth.ConsensusPacket
	blockStateDetails := cph.blockStateDetailsMap[parentHash]
	blockRoundDetails := blockStateDetails.blockRoundMap[blockStateDetails.currentRound]

	if blockRoundDetails.selfProposed == true {
		return cph.broadCast(blockRoundDetails.selfProposalPacket)
	}

	proposalDetails := &ProposalDetails{}

	proposalDetails.Round = blockStateDetails.currentRound
	if blockStateDetails.currentRound < MAX_ROUND { //No transactions after this round, to reduce chance of FLP
		txnCount := len(txns)
		maxTxns := defaults.GetMaxTransactionsForBlock(blockNumber)
		if txnCount > maxTxns {
			txnCount = maxTxns
		}
		proposalDetails.Txns = make([]common.Hash, txnCount)
		for i := 0; i < len(proposalDetails.Txns); i++ {
			proposalDetails.Txns[i].CopyFrom(txns[i])
		}
	} else {
		proposalDetails.Txns = make([]common.Hash, 0)
	}
	proposalDetails.BlockTime = GetProposalTime(blockNumber)

	log.Debug("ProposeBlock with txns", "count", len(proposalDetails.Txns))

	data, err := rlp.EncodeToBytes(proposalDetails)

	if err != nil {
		return err
	}

	var dataToSend []byte

	if cph.GetLatestBlockNumber() >= defaults.DefaultConfig.PosConfig.PACKET_PROTOCOL_START_BLOCK {
		dataToSend = append([]byte{ConsensusNetworkProtocolVersion}, append([]byte{byte(CONSENSUS_PACKET_TYPE_PROPOSE_BLOCK)}, data...)...)
	} else {
		dataToSend = append([]byte{byte(CONSENSUS_PACKET_TYPE_PROPOSE_BLOCK)}, data...)
	}

	fullSignNeeded := shouldSignFull(blockNumber)
	packet, err = cph.createConsensusPacket(parentHash, dataToSend, fullSignNeeded, blockNumber)
	if err != nil {
		log.Error("createConsensusPacket", "error", err)
		return err
	}

	var startIndex int
	if packet.ConsensusData[0] >= MinConsensusNetworkProtocolVersion {
		startIndex = 2
	} else {
		startIndex = 1
	}

	proposalDetails1 := ProposalDetails{}

	err = rlp.DecodeBytes(packet.ConsensusData[startIndex:], &proposalDetails1)
	if err != nil {
		return err
	}

	err = cph.handleProposeBlockPacket(cph.account.Address, packet, true)

	if err != nil {
		return err
	}

	return cph.broadCast(packet)
}

func (cph *ConsensusHandler) ackBlockProposalTimeout(parentHash common.Hash) error {
	blockStateDetails := cph.blockStateDetailsMap[parentHash]
	blockRoundDetails := blockStateDetails.blockRoundMap[blockStateDetails.currentRound]

	if blockRoundDetails.selfAckd == true {
		log.Debug("ackBlockProposalTimeout selfAckd", "parentHash", parentHash)
	} else {
		if blockRoundDetails.state == BLOCK_STATE_WAITING_FOR_PROPOSAL {
		} else {
			if blockRoundDetails.state == BLOCK_STATE_WAITING_FOR_PROPOSAL_ACKS {
			} else {
				return errors.New("unexpected state")
			}
		}

		proposalAckDetails := &ProposalAckDetails{
			ProposalAckVoteType: VOTE_TYPE_NIL,
			Round:               blockStateDetails.currentRound,
		}

		nilProp, err := lookupNilVoteProposalHash(blockStateDetails.nilVoteProposalHashes, blockStateDetails.currentRound)
		if err != nil {
			return err
		}
		proposalAckDetails.ProposalHash.CopyFrom(nilProp)

		data, err := rlp.EncodeToBytes(&proposalAckDetails)

		if err != nil {
			return err
		}

		var dataToSend []byte

		if cph.GetLatestBlockNumber() >= defaults.DefaultConfig.PosConfig.PACKET_PROTOCOL_START_BLOCK {
			dataToSend = append([]byte{ConsensusNetworkProtocolVersion}, append([]byte{byte(CONSENSUS_PACKET_TYPE_ACK_BLOCK_PROPOSAL)}, data...)...)
		} else {
			dataToSend = append([]byte{byte(CONSENSUS_PACKET_TYPE_ACK_BLOCK_PROPOSAL)}, data...)
		}

		packet, err := cph.createConsensusPacket(parentHash, dataToSend, defaults.IsCryptoBreakglassMode(blockStateDetails.blockNumber), blockStateDetails.blockNumber)
		if err != nil {
			return err
		}

		pkt := eth.NewConsensusPacket(packet)
		blockRoundDetails.proposalAckPackets[cph.account.Address] = &pkt
		blockRoundDetails.validatorProposalAcks[cph.account.Address] = proposalAckDetails
		blockRoundDetails.selfAckd = true
		blockRoundDetails.selfAckPacket = packet
		blockRoundDetails.selfAckProposalVoteType = proposalAckDetails.ProposalAckVoteType
		blockRoundDetails.blockVoteType = VOTE_TYPE_NIL
		log.Debug("blockVoteType a3", "parentHash", parentHash)
	}

	okVotes := 0
	nilVotes := 0
	mismatchedVotes := 0
	okVotesDepositCount := big.NewInt(0)
	nilVotesDepositCount := big.NewInt(0)
	totalVotesDepositCount := big.NewInt(0)

	for val, ack := range blockRoundDetails.validatorProposalAcks {
		log.Debug("validatorProposalAcks", "validator", val, "deposit", blockStateDetails.filteredValidatorsDepositMap[val], "voteType", ack.ProposalAckVoteType)
		if ack.ProposalAckVoteType == VOTE_TYPE_OK {
			if ack.ProposalHash.IsEqualTo(blockRoundDetails.proposalHash) {
				okVotes = okVotes + 1
				okVotesDepositCount = common.SafeAddBigInt(okVotesDepositCount, blockStateDetails.filteredValidatorsDepositMap[val])
			} else {
				mismatchedVotes = mismatchedVotes + 1
			}
			totalVotesDepositCount = common.SafeAddBigInt(totalVotesDepositCount, blockStateDetails.filteredValidatorsDepositMap[val])
		} else if ack.ProposalAckVoteType == VOTE_TYPE_NIL {
			nilVotes = nilVotes + 1
			nilVotesDepositCount = common.SafeAddBigInt(nilVotesDepositCount, blockStateDetails.filteredValidatorsDepositMap[val])
			totalVotesDepositCount = common.SafeAddBigInt(totalVotesDepositCount, blockStateDetails.filteredValidatorsDepositMap[val])
		} else {
			return errors.New("unexpected")
		}
	}

	log.Debug("ackBlockProposalTimeout", "totalBlockDepositValue", blockStateDetails.totalBlockDepositValue, "okVotesDepositCount",
		okVotesDepositCount, "okVotesDepositCount", okVotesDepositCount, "nilVotesDepositCount", nilVotesDepositCount,
		"totalVotesDepositCount", totalVotesDepositCount, "okVotes", okVotes, "nilVotes", nilVotes, "mismatchedVotes", mismatchedVotes,
		"blockMinWeightedProposalsRequired", blockStateDetails.blockMinWeightedProposalsRequired)

	if okVotesDepositCount.Cmp(blockStateDetails.blockMinWeightedProposalsRequired) >= 0 {
		//Do nothing since these votes were likely received after timeout. Wait for transition to next round.
	} else if nilVotesDepositCount.Cmp(blockStateDetails.blockMinWeightedProposalsRequired) >= 0 { //handle timeout differently?
		blockRoundDetails.state = BLOCK_STATE_WAITING_FOR_PRECOMMITS
		blockRoundDetails.precommitInitTime = time.Now()
		blockRoundDetails.blockVoteType = VOTE_TYPE_NIL
		nilPc, err := lookupNilVotePrecommitHash(blockStateDetails.nilVotePrecommitHashes, blockStateDetails.currentRound)
		if err != nil {
			return err
		}
		blockRoundDetails.precommitHash.CopyFrom(nilPc)
	} else {
		if HasExceededTimeThreshold(blockRoundDetails.initTime, int64(ACK_BLOCK_TIMEOUT_MS*int(blockRoundDetails.Round))) {
			if totalVotesDepositCount.Cmp(blockStateDetails.totalBlockDepositValue) >= 0 ||
				totalVotesDepositCount.Cmp(blockStateDetails.blockMinWeightedProposalsRequired) >= 0 {
				blockStateDetails.blockRoundMap[blockStateDetails.currentRound] = blockRoundDetails
				cph.blockStateDetailsMap[parentHash] = blockStateDetails
				err := cph.initializeNewBlockRound(NEW_ROUND_REASON_WAIT_ACK_BLOCK_PROPOSAL_TIMEOUT)
				if err != nil {
					return err
				}
				return nil
			} else {
				ok, err := cph.shouldMoveToNextRoundProposalAcks(parentHash, blockStateDetails.blockNumber)
				if err != nil {
					return err
				}
				if ok == true {
					blockStateDetails.blockRoundMap[blockStateDetails.currentRound] = blockRoundDetails
					cph.blockStateDetailsMap[parentHash] = blockStateDetails
					err := cph.initializeNewBlockRound(NEW_ROUND_REASON_WAIT_ACK_BLOCK_PROPOSAL_HIGHER_ROUND)
					if err != nil {
						return err
					}
					return nil
				}
			}
		}
	}

	blockStateDetails.blockRoundMap[blockStateDetails.currentRound] = blockRoundDetails
	cph.blockStateDetailsMap[parentHash] = blockStateDetails

	err := cph.broadCast(blockRoundDetails.selfAckPacket)
	if err != nil {
		return err
	}

	return cph.broadcastPreviousRoundPackets(parentHash)
}

func (cph *ConsensusHandler) broadcastPreviousRoundPackets(parentHash common.Hash) error {
	blockStateDetails := cph.blockStateDetailsMap[parentHash]
	blockRoundDetails := blockStateDetails.blockRoundMap[blockStateDetails.currentRound]

	if blockRoundDetails.Round > 1 {
		for i := byte(1); i < blockRoundDetails.Round; i = i + 1 {
			prevBlockRoundDetails := blockStateDetails.blockRoundMap[blockStateDetails.currentRound] //bug not reverted by choice
			if prevBlockRoundDetails.selfAckd {
				log.Debug("Broadcasting selfAckPacket", "parentHash", parentHash, "round", i)
				err := cph.broadCast(prevBlockRoundDetails.selfAckPacket)
				if err != nil {
					log.Error("broadcastPreviousRoundPackets", "err", err)
					return err
				}
			}
		}
	}

	return nil
}

func (cph *ConsensusHandler) ackBlockProposal(parentHash common.Hash) error {
	log.Debug("ackBlockProposal")
	blockStateDetails := cph.blockStateDetailsMap[parentHash]
	blockRoundDetails := blockStateDetails.blockRoundMap[blockStateDetails.currentRound]

	if blockRoundDetails.selfAckd == true {
		shouldPropose, err := cph.isBlockProposer(parentHash, &blockStateDetails.filteredValidatorsDepositMap, blockStateDetails.currentRound, blockStateDetails)
		if err != nil {
			return err
		}
		if shouldPropose {
			cph.broadCast(blockRoundDetails.selfProposalPacket)
		}
	} else {
		if blockRoundDetails.state != BLOCK_STATE_WAITING_FOR_PROPOSAL_ACKS {
			return errors.New("unexpected state")
		}

		if (blockStateDetails.currentRound >= MAX_ROUND && len(blockRoundDetails.blockProposalDetails.Txns) > 0) ||
			len(blockRoundDetails.blockProposalDetails.Txns) > defaults.GetMaxTransactionsForBlock(blockStateDetails.blockNumber) {
			log.Debug("ackBlockProposal", "blockStateDetails.currentRound", blockStateDetails.currentRound,
				"len(blockRoundDetails.blockProposalDetails.Txns)", len(blockRoundDetails.blockProposalDetails.Txns), "blockStateDetails.blockNumber", blockStateDetails.blockNumber)
			return errors.New("unexpected transaction count")
		} else {
			//Find if any new transactions we don't know yet
			unknownTxns := make([]common.Hash, 0)
			for i := 0; i < len(blockRoundDetails.blockProposalDetails.Txns); i++ {
				_, txnExists := blockRoundDetails.selfKnownTransactions[blockRoundDetails.blockProposalDetails.Txns[i]]
				if txnExists == false {
					log.Debug("===============ackBlockProposal unknown txns", "hash", blockRoundDetails.blockProposalDetails.Txns[i])
					unknownTxns = append(unknownTxns, blockRoundDetails.blockProposalDetails.Txns[i])
				}
			}
			if len(unknownTxns) > 0 {
				err := cph.p2pHandler.RequestTransactions(unknownTxns)
				if err != nil {
					return errors.New("unknown transactions")
				}
			}
		}

		var voteType VoteType
		if blockStateDetails.currentRound >= MAX_ROUND {
			voteType = VOTE_TYPE_NIL
		} else {
			voteType = VOTE_TYPE_OK
		}

		proposalAckDetails := &ProposalAckDetails{
			ProposalAckVoteType: voteType,
			Round:               blockStateDetails.currentRound,
		}

		if blockStateDetails.currentRound >= MAX_ROUND {
			nilProp, err := lookupNilVoteProposalHash(blockStateDetails.nilVoteProposalHashes, blockStateDetails.currentRound)
			if err != nil {
				return err
			}
			proposalAckDetails.ProposalHash.CopyFrom(nilProp)
		} else {
			proposalAckDetails.ProposalHash.CopyFrom(blockRoundDetails.proposalHash)
		}

		data, err := rlp.EncodeToBytes(proposalAckDetails)

		if err != nil {
			return err
		}

		var dataToSend []byte

		if cph.GetLatestBlockNumber() >= defaults.DefaultConfig.PosConfig.PACKET_PROTOCOL_START_BLOCK {
			dataToSend = append([]byte{ConsensusNetworkProtocolVersion}, append([]byte{byte(CONSENSUS_PACKET_TYPE_ACK_BLOCK_PROPOSAL)}, data...)...)
		} else {
			dataToSend = append([]byte{byte(CONSENSUS_PACKET_TYPE_ACK_BLOCK_PROPOSAL)}, data...)
		}
		packet, err := cph.createConsensusPacket(parentHash, dataToSend, defaults.IsCryptoBreakglassMode(blockStateDetails.blockNumber), blockStateDetails.blockNumber)
		if err != nil {
			return err
		}

		pkt := eth.NewConsensusPacket(packet)
		blockRoundDetails.proposalAckPackets[cph.account.Address] = &pkt
		blockRoundDetails.validatorProposalAcks[cph.account.Address] = proposalAckDetails
		blockRoundDetails.selfAckd = true
		blockRoundDetails.selfAckPacket = packet
		blockRoundDetails.selfAckProposalVoteType = proposalAckDetails.ProposalAckVoteType
	}

	okVotesCount := 0
	nilVotesCount := 0
	mismatchedVotesCount := 0
	okVotesDepositCount := big.NewInt(0)
	nilVotesDepositCount := big.NewInt(0)
	totalVotesDepositCount := big.NewInt(0)

	for val, ack := range blockRoundDetails.validatorProposalAcks {
		log.Debug("validatorProposalAcks", "validator", val, "deposit", blockStateDetails.filteredValidatorsDepositMap[val], "voteType", ack.ProposalAckVoteType)
		if ack.ProposalAckVoteType == VOTE_TYPE_OK {
			if ack.ProposalHash.IsEqualTo(blockRoundDetails.proposalHash) {
				okVotesCount = okVotesCount + 1
				okVotesDepositCount = common.SafeAddBigInt(okVotesDepositCount, blockStateDetails.filteredValidatorsDepositMap[val])
			} else {
				mismatchedVotesCount = mismatchedVotesCount + 1
			}
			totalVotesDepositCount = common.SafeAddBigInt(totalVotesDepositCount, blockStateDetails.filteredValidatorsDepositMap[val])
		} else if ack.ProposalAckVoteType == VOTE_TYPE_NIL {
			nilVotesCount = nilVotesCount + 1
			nilVotesDepositCount = common.SafeAddBigInt(nilVotesDepositCount, blockStateDetails.filteredValidatorsDepositMap[val])
			totalVotesDepositCount = common.SafeAddBigInt(totalVotesDepositCount, blockStateDetails.filteredValidatorsDepositMap[val])
		} else {
			log.Debug("unexpected")
			return errors.New("unexpected")
		}
	}

	log.Debug("ackBlockProposal", "totalBlockDepositValue", blockStateDetails.totalBlockDepositValue, "okVotesDepositCount",
		okVotesDepositCount, "okVotesDepositCount", okVotesDepositCount, "nilVotesDepositCount", nilVotesDepositCount, "totalVotesDepositCount", totalVotesDepositCount,
		"okVotes", okVotesCount, "nilVotes", nilVotesCount, "blockMinWeightedProposalsRequired", blockStateDetails.blockMinWeightedProposalsRequired)

	if okVotesDepositCount.Cmp(blockStateDetails.blockMinWeightedProposalsRequired) >= 0 && blockRoundDetails.selfAckProposalVoteType == VOTE_TYPE_OK { //For ok votes, vote type should match
		blockRoundDetails.state = BLOCK_STATE_WAITING_FOR_PRECOMMITS
		blockRoundDetails.precommitInitTime = time.Now()
		blockRoundDetails.precommitHash.CopyFrom(getOkVotePreCommitHash(parentHash, blockRoundDetails.proposalHash, blockStateDetails.currentRound))
		blockRoundDetails.blockVoteType = VOTE_TYPE_OK
		log.Debug("blockVoteType a1", "parentHash", parentHash)
		blockStateDetails.ackProposalTime = Elapsed(blockStateDetails.initTime)
	} else if nilVotesDepositCount.Cmp(blockStateDetails.blockMinWeightedProposalsRequired) >= 0 { //handle timeout differently? for nil votes, it is ok to accept NIL vote even if self vote is OK
		blockRoundDetails.state = BLOCK_STATE_WAITING_FOR_PRECOMMITS
		blockRoundDetails.precommitInitTime = time.Now()
		nilPc, err := lookupNilVotePrecommitHash(blockStateDetails.nilVotePrecommitHashes, blockStateDetails.currentRound)
		if err != nil {
			return err
		}
		blockRoundDetails.precommitHash.CopyFrom(nilPc)
		log.Debug("blockVoteType a2", "parentHash", parentHash)
		blockRoundDetails.blockVoteType = VOTE_TYPE_NIL
	} else {
		if totalVotesDepositCount.Cmp(blockStateDetails.totalBlockDepositValue) >= 0 ||
			totalVotesDepositCount.Cmp(blockStateDetails.blockMinWeightedProposalsRequired) >= 0 && HasExceededTimeThreshold(blockRoundDetails.initTime, int64(ACK_BLOCK_TIMEOUT_MS*int(blockRoundDetails.Round))) {
			blockStateDetails.blockRoundMap[blockStateDetails.currentRound] = blockRoundDetails
			cph.blockStateDetailsMap[parentHash] = blockStateDetails
			err := cph.initializeNewBlockRound(NEW_ROUND_REASON_WAIT_ACK_BLOCK_PROPOSAL_TIMEOUT)
			if err != nil {
				return err
			}
			log.Debug("blockVoteType a3", "parentHash", parentHash)
			return nil
		} else {
			ok, err := cph.shouldMoveToNextRoundProposalAcks(parentHash, blockStateDetails.blockNumber)
			if err != nil {
				return err
			}
			if ok == true {
				blockStateDetails.blockRoundMap[blockStateDetails.currentRound] = blockRoundDetails
				cph.blockStateDetailsMap[parentHash] = blockStateDetails
				err := cph.initializeNewBlockRound(NEW_ROUND_REASON_WAIT_ACK_BLOCK_PROPOSAL_HIGHER_ROUND)
				if err != nil {
					return err
				}
				return nil
			}
		}
	}

	blockStateDetails.blockRoundMap[blockStateDetails.currentRound] = blockRoundDetails
	cph.blockStateDetailsMap[parentHash] = blockStateDetails

	err := cph.broadCast(blockRoundDetails.selfAckPacket)
	if err != nil {
		return err
	}

	return cph.broadcastPreviousRoundPackets(parentHash)
}

func (cph *ConsensusHandler) precommitBlock(parentHash common.Hash) error {
	blockStateDetails, ok := cph.blockStateDetailsMap[parentHash]
	blockRoundDetails := blockStateDetails.blockRoundMap[blockStateDetails.currentRound]

	if ok == false || blockRoundDetails.selfAckPacket == nil {
		return errors.New("invalid state 1")
	}

	if blockRoundDetails.state != BLOCK_STATE_WAITING_FOR_PRECOMMITS {
		return errors.New("invalid state 2")
	}

	if blockRoundDetails.selfPrecommited == true {
		log.Debug("precommitBlock broadcast")
		cph.broadCast(blockRoundDetails.selfAckPacket)
		cph.broadCast(blockRoundDetails.selfPrecommitPacket)
		return cph.handlePrecommitPacket(cph.account.Address, blockRoundDetails.selfPrecommitPacket, true)
	}

	precommit := &PreCommitDetails{
		PrecommitHash: blockRoundDetails.precommitHash,
		Round:         blockRoundDetails.Round,
	}

	data, err := rlp.EncodeToBytes(precommit)

	if err != nil {
		return err
	}

	var dataToSend []byte

	if cph.GetLatestBlockNumber() >= defaults.DefaultConfig.PosConfig.PACKET_PROTOCOL_START_BLOCK {
		dataToSend = append([]byte{ConsensusNetworkProtocolVersion}, append([]byte{byte(CONSENSUS_PACKET_TYPE_PRECOMMIT_BLOCK)}, data...)...)
	} else {
		dataToSend = append([]byte{byte(CONSENSUS_PACKET_TYPE_PRECOMMIT_BLOCK)}, data...)
	}

	packet, err := cph.createConsensusPacket(parentHash, dataToSend, defaults.IsCryptoBreakglassMode(blockStateDetails.blockNumber), blockStateDetails.blockNumber)
	if err != nil {
		return err
	}

	err = cph.handlePrecommitPacket(cph.account.Address, packet, true)

	if err != nil {
		log.Debug("precommitBlock handlePrecommitPacket error", err)
		return err
	}

	cph.broadCast(blockRoundDetails.selfAckPacket)
	return cph.broadCast(packet)
}

func (cph *ConsensusHandler) commitBlock(parentHash common.Hash) error {
	blockStateDetails, ok := cph.blockStateDetailsMap[parentHash]
	blockRoundDetails := blockStateDetails.blockRoundMap[blockStateDetails.currentRound]

	if ok == false || blockRoundDetails.selfAckPacket == nil || blockRoundDetails.selfPrecommitPacket == nil {
		return errors.New("invalid state 1")
	}

	if blockRoundDetails.state != BLOCK_STATE_WAITING_FOR_COMMITS {
		return errors.New("invalid state 2")
	}

	if blockRoundDetails.selfCommited == true {
		cph.broadCast(blockRoundDetails.selfAckPacket)
		cph.broadCast(blockRoundDetails.selfPrecommitPacket)
		cph.broadCast(blockRoundDetails.selfCommitPacket)
		return cph.handleCommitPacket(cph.account.Address, blockRoundDetails.selfCommitPacket, true)
	}

	commitDetails := &CommitDetails{
		Round: blockRoundDetails.Round,
	}
	commitDetails.CommitHash.CopyFrom(getCommitHash(blockRoundDetails.precommitHash))

	data, err := rlp.EncodeToBytes(commitDetails)

	if err != nil {
		return err
	}

	var dataToSend []byte

	if cph.GetLatestBlockNumber() >= defaults.DefaultConfig.PosConfig.PACKET_PROTOCOL_START_BLOCK {
		dataToSend = append([]byte{ConsensusNetworkProtocolVersion}, append([]byte{byte(CONSENSUS_PACKET_TYPE_COMMIT_BLOCK)}, data...)...)
	} else {
		dataToSend = append([]byte{byte(CONSENSUS_PACKET_TYPE_COMMIT_BLOCK)}, data...)
	}

	packet, err := cph.createConsensusPacket(parentHash, dataToSend, defaults.IsCryptoBreakglassMode(blockStateDetails.blockNumber), blockStateDetails.blockNumber)
	if err != nil {
		return err
	}

	err = cph.handleCommitPacket(cph.account.Address, packet, true)

	if err != nil {
		log.Debug("commitBlock handleCommitPacket error", "err", err)
		return err
	}

	return cph.broadCast(packet)
}

func (cph *ConsensusHandler) shouldBreakglassNilVote(blockNumber uint64) bool {
	blockNumStr := strconv.FormatUint(blockNumber, 10)

	datadir := node.DefaultDataDir()
	hashFilePath := filepath.Join(datadir, blockNumStr)
	log.Debug("shouldBreakglassNilVote", "path", hashFilePath, "blockNumber", blockNumber)

	_, err := os.Stat(hashFilePath)

	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			log.Debug("shouldBreakglassNilVote nilvote not found", "blockNumStr", blockNumStr)
		}
		return false
	}

	log.Warn("shouldBreakglassNilVote file exists", "path", hashFilePath, "blockNumber", blockNumber)

	return true
}

func (cph *ConsensusHandler) DoesPreviousHashMatch(parentHash common.Hash) (bool, error) {
	if SKIP_HASH_CHECK || defaults.SkipConsensusStartupHashCheck() {
		log.Warn("SKIP_CONSENSUS_STARTUP_HASH_CHECK is set, skipping hash check")
		return false, nil
	}

	datadir := node.DefaultDataDir()
	hashFilePath := filepath.Join(datadir, "previoushash.txt")
	log.Debug("DoesPreviousHashMatch", "path", hashFilePath, "parentHash", parentHash)

	if _, err := os.Stat(hashFilePath); errors.Is(err, os.ErrNotExist) {
		log.Debug("DoesPreviousHashMatch previous hash not found")
		return false, nil
	}

	b, err := ioutil.ReadFile(hashFilePath)
	if err != nil {
		log.Warn("DoesPreviousHashMatch", "err", err, "hashFilePath", hashFilePath)
		return false, err
	}
	hash := common.HexToHash(string(b))

	if hash.IsEqualTo(parentHash) {
		return true, nil
	}

	log.Debug("Previous doesn't match current parentHash, is ok to proceed with consensus", "previous", hash.Hex(), "current parentHash", parentHash.Hex())
	return false, nil
}

func ensureDir(dirName string) error {
	err := os.Mkdir(dirName, os.ModeDir)
	if err == nil {
		return nil
	}
	if os.IsExist(err) {
		// check that the existing path is a directory
		info, err := os.Stat(dirName)
		if err != nil {
			return err
		}
		if !info.IsDir() {
			return errors.New("path exists but is not a directory")
		}
		return nil
	}
	return err
}

func (cph *ConsensusHandler) SaveHash(parentHash common.Hash) error {
	datadir := node.DefaultDataDir()
	hashFilePath := filepath.Join(datadir, "previoushash.txt")

	if err := ensureDir(datadir); err != nil {
		return err
	}

	f, err := os.Create(hashFilePath)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString(parentHash.Hex())
	if err != nil {
		return err
	}

	return nil
}

func (cph *ConsensusHandler) HandleConsensus(parentHash common.Hash, txns []common.Hash, blockNumber uint64) error {
	log.Debug("HandleConsensus start")
	cph.outerPacketLock.Lock()
	defer cph.outerPacketLock.Unlock()

	const MaxRand = 9
	const minRand = 1

	var rndBuf [4]byte
	rand.Read(rndBuf[:])
	rndVal := int(binary.LittleEndian.Uint32(rndBuf[:]))%(MaxRand-minRand) + minRand
	var logLevel log.Lvl
	if rndVal == 1 {
		logLevel = log.LvlInfo
	} else {
		logLevel = log.LvlDebug
	}

	if blockNumber < cph.lastBlockNumber {
		log.Warn("HandleConsensus", "blockNumber", blockNumber, "cph.lastBlockNumber", cph.lastBlockNumber)
		return errors.New("HandleConsensus block number out of range")
	}

	cph.SetLatestBlockNumber(blockNumber)
	if defaults.IsCryptoBreakglassMode(blockNumber) {
		log.Debug("IsCryptoBreakglassMode mode is set")
		defaults.SetCryptoSigningMode(byte(crypto.MLDSA_ED25519_SLHDSA_FULL_ID))
	}

	if cph.initialized == false {
		matched, err := cph.DoesPreviousHashMatch(parentHash)
		if err != nil {
			log.Warn("DoesPreviousHashMatch on parent hash failed", "error", err)
			return err
		}

		if defaults.SkipStartupDelay() && matched && rndVal == 1 {
			log.Warn("Previous block hash before restart matches current parentHash. Will wait for one block to get mined before starting.", "parentHash", parentHash)
			return errors.New("Waiting for previous block to mine")
		}

		cph.initTime = time.Now()
		cph.packetHashLastSentMap = make(map[common.Hash]time.Time)
		cph.packetStats = PacketStats{}
		cph.startBlockNumber = blockNumber
		cph.initialized = true

		return errors.New("starting up")
	}

	if cph.lastBlockNumber == blockNumber {
		if Elapsed(cph.lastBlockNumberChangeTime) >= STALE_BLOCK_WARN_TIME && rndVal == 1 {
			log.Warn("Stale Block. Please check your connection.", "blockNumber", blockNumber, "lastBlockChangeTime", cph.lastBlockNumberChangeTime)
		}
	} else {
		cph.lastBlockNumber = blockNumber
		cph.lastBlockNumberChangeTime = time.Now()
	}

	if defaults.SkipStartupDelay() == false && HasExceededTimeThreshold(cph.initTime, STARTUP_DELAY_MS) == false {
		log.Write(logLevel, "Waiting to startup...", "elapsed ms", Elapsed(cph.initTime), "pending txn count", len(txns), "STARTUP_DELAY_MS", STARTUP_DELAY_MS)
		return errors.New("starting up")
	}

	err := cph.initializeBlockStateIfRequired(parentHash, blockNumber)
	if err != nil {
		return err
	}

	cph.cleanupBlockState()

	blockStateDetails, ok := cph.blockStateDetailsMap[parentHash]
	if ok == false || blockStateDetails == nil {
		log.Warn("HandleConsensus blockStateDetails is unexpectedly nil", "parentHash", parentHash, "currentParentHash", cph.currentParentHash)
		return errors.New("HandleConsensus blockStateDetails is unexpectedly nil")
	}
	if blockStateDetails.skipValidation {
		log.Write(logLevel, "Waiting for block to be mined by other validators.", "block", blockNumber, "parentHash", parentHash)
		return errors.New("skipping validation")
	}
	blockRoundDetails := blockStateDetails.blockRoundMap[blockStateDetails.currentRound]

	_, ok = blockStateDetails.filteredValidatorsDepositMap[cph.account.Address]
	if ok == false {
		return errors.New("not a validator in this block")
	}

	shouldPropose, err := cph.isBlockProposer(parentHash, &blockStateDetails.filteredValidatorsDepositMap, blockStateDetails.currentRound, blockStateDetails)
	if err != nil {
		return err
	}

	cph.processOutOfOrderPackets(parentHash, blockNumber)

	err = errors.New("not ready yet")

	log.Write(logLevel, "HandleConsensus", "parentHash", parentHash, "blockNumber", blockNumber, "currentRound", blockStateDetails.currentRound, "state", blockRoundDetails.state, "blockVoteType", blockRoundDetails.blockVoteType,
		"selfAckProposalVoteType", blockRoundDetails.selfAckProposalVoteType,
		"shouldPropose", shouldPropose, "currTxns", len(txns), "okVoteBlocks", cph.okVoteBlocks, "nilVoteBlocks", cph.nilVoteBlocks,
		"totalTransactions", cph.totalTransactions, "maxTransactionsInBlock", cph.maxTransactionsInBlock, "maxTransactionsBlockTime", cph.maxTransactionsBlockTime,
		"pending txns", len(txns), "TotalIncomingPackets", cph.packetStats.TotalIncomingPacketCount, "newRoundReason", blockRoundDetails.newRoundReason,
		"session startBlockNumber", cph.startBlockNumber, "session duration", time.Since(cph.initTime), "session blocksSkippedValidation", blockStateDetails.blocksSkippedValidation)

	// Consensus-step functions below (proposeBlock, ackBlockProposal, precommitBlock, etc.)
	// return error, but the caller (HandleTransactions) only expects either nil (success/finalized)
	// or the sentinel "not ready yet" error to schedule a retry. Individual step errors are already
	// logged inside each function, so propagating them here would break the retry loop contract.
	if blockRoundDetails.state == BLOCK_STATE_WAITING_FOR_PROPOSAL {
		blockRoundDetails.selfKnownTransactions = make(map[common.Hash]bool) //reset, since txn list could have changed (added or removed)
		for _, txn := range txns {
			blockRoundDetails.selfKnownTransactions[txn] = true
		}
		blockStateDetails.blockRoundMap[blockStateDetails.currentRound] = blockRoundDetails
		cph.blockStateDetailsMap[parentHash] = blockStateDetails

		if shouldPropose {
			cph.proposeBlock(parentHash, txns, blockNumber)
		} else {

			if cph.shouldBreakglassNilVote(blockNumber) {
				log.Warn("Breakglassing force nil vote")
				cph.ackBlockProposalTimeout(parentHash)
			} else {
				var timeoutMs int64
				if shouldSignFull(blockNumber) {
					timeoutMs = FULL_BLOCK_TIMEOUT_MS
				} else {
					timeoutMs = BLOCK_TIMEOUT_MS
				}
				if HasExceededTimeThreshold(blockRoundDetails.initTime, timeoutMs*int64(blockRoundDetails.Round)) {
					cph.ackBlockProposalTimeout(parentHash)
				} else {
					if blockRoundDetails.proposalPacket != nil && len(txns) > 0 { //packet was received earlier, but transactions might not have been present
						go cph.HandleConsensusPacket(blockRoundDetails.proposalPacket, "") //in a sub-routine to prevent lock
					}
					cph.requestConsensusData(blockStateDetails)
				}
			}
		}
	} else if blockRoundDetails.state == BLOCK_STATE_WAITING_FOR_PROPOSAL_ACKS {
		blockStateDetails.blockRoundMap[blockStateDetails.currentRound] = blockRoundDetails
		cph.blockStateDetailsMap[parentHash] = blockStateDetails

		cph.requestConsensusData(blockStateDetails)
		if blockRoundDetails.selfAckProposalVoteType == VOTE_TYPE_NIL {
			cph.ackBlockProposalTimeout(parentHash)
		} else {
			cph.ackBlockProposal(parentHash)
		}
	} else if blockRoundDetails.state == BLOCK_STATE_WAITING_FOR_PRECOMMITS {
		shouldMove, err := cph.shouldMoveToNextRoundPrecommit(parentHash, blockNumber)
		if err == nil && shouldMove {
			return cph.initializeNewBlockRound(NEW_ROUND_REASON_WAIT_PRECOMMIT_TIMEOUT)
		} else {
			cph.requestConsensusData(blockStateDetails)
			cph.precommitBlock(parentHash)
		}
	} else if blockRoundDetails.state == BLOCK_STATE_WAITING_FOR_COMMITS {
		cph.requestConsensusData(blockStateDetails)
		cph.commitBlock(parentHash)
	} else if blockRoundDetails.state == BLOCK_STATE_RECEIVED_COMMITS {
		// broadCast is best-effort; failures are transient network issues and the
		// commit will be retried or fetched by peers, so it is safe to ignore.
		cph.broadCast(blockRoundDetails.selfCommitPacket)
		err = nil
	}

	return err
}

func (cph *ConsensusHandler) createConsensusPacket(parentHash common.Hash, data []byte, fullSign bool, blockNumber uint64) (*eth.ConsensusPacket, error) {
	if cph.signFn == nil {
		return nil, errors.New("signFn is not set")
	}
	// Validator breakglass: all consensus packets are full-signed (transactions unaffected).
	if !fullSign && defaults.IsValidatorBreakglassMode(blockNumber) {
		fullSign = true
	}
	dataToSign := append(parentHash.Bytes(), data...)
	var signature []byte
	var err error
	if fullSign {
		var signContext []byte
		if blockNumber < defaults.DefaultConfig.PosConfig.SigAlgSwitchBlock {
			signContext = FULL_SIGN_CONTEXT
		} else {
			signContext = FULL_SIGN_CONTEXT_V2
		}

		log.Debug("createConsensusPacket", "parentHash", parentHash, "fullSign", fullSign)
		signature, err = cph.signFnWithContext(cph.account, accounts.MimetypeProofOfStake, dataToSign, signContext)
	} else {
		log.Debug("createConsensusPacket", "parentHash", parentHash, "fullSign", fullSign)
		sigAlg := byte(crypto.DILITHIUM_ED25519_SPHINCS_COMPACT_ID)
		if blockNumber >= defaults.DefaultConfig.PosConfig.SigAlgSwitchBlock {
			sigAlg = byte(crypto.MLDSA_ED25519_SLHDSA_COMPACT_ID)
		}
		signature, err = cph.signFn(cph.account, accounts.MimetypeProofOfStake, dataToSign, sigAlg)
	}
	if err != nil {
		log.Debug("createConsensusPacket signAndSend failed", "err", err)
		return nil, err
	}

	packet := &eth.ConsensusPacket{
		ParentHash: parentHash,
	}

	packet.ConsensusData = make([]byte, len(data))
	copy(packet.ConsensusData, data)

	packet.Signature = make([]byte, len(signature))
	copy(packet.Signature, signature)

	return packet, nil
}

func (cph *ConsensusHandler) cleanupBroadcast() {
	var toRemove []common.Hash
	for k, v := range cph.packetHashLastSentMap {
		elapsed := Elapsed(v)
		if elapsed >= BROADCAST_CLEANUP_DELAY {
			toRemove = append(toRemove, k)
		}
	}
	for _, k := range toRemove {
		delete(cph.packetHashLastSentMap, k)
	}
}

func (cph *ConsensusHandler) broadCast(packet *eth.ConsensusPacket) error {
	cph.p2pLock.Lock()
	defer cph.p2pLock.Unlock()
	if packet == nil {
		debug.PrintStack()
		return errors.New("packet is nil")
	}

	if cph.latestBlockNumber >= defaults.DefaultConfig.PosConfig.PACKET_PROTOCOL_START_BLOCK {
		sendCount := cph.peerHandler.BroadcastLocalPacket(packet)
		if sendCount > 8 {
			return nil
		}
	}

	dataToHash := append(packet.ParentHash.Bytes(), packet.ConsensusData...)
	digestHash := crypto.Keccak256(dataToHash)
	var hash common.Hash
	hash.SetBytes(digestHash)

	var startIndex int
	if packet.ConsensusData[0] >= MinConsensusNetworkProtocolVersion {
		startIndex = 2
	} else {
		startIndex = 1
	}

	packetType := ConsensusPacketType(packet.ConsensusData[startIndex-1])
	lastSent, ok := cph.packetHashLastSentMap[hash]
	if ok == false {
		cph.packetHashLastSentMap[hash] = time.Now()
		log.Debug("Broadcasting packet", "hash", hash, "packetType", packetType)
	} else {
		elapsed := Elapsed(lastSent)
		if elapsed > BROADCAST_RESEND_DELAY {
			cph.packetHashLastSentMap[hash] = time.Now()
			log.Debug("Rebroadcasting packet", "hash", hash, "packetType", packetType)
		} else {
			log.Debug("Skipping broadcasting packet", "hash", hash, "packetType", packetType)
			return nil
		}
	}

	cph.cleanupBroadcast()
	go cph.p2pHandler.BroadcastConsensusData(packet)

	return nil
}

func (cph *ConsensusHandler) getRequestConsensusDataPacket(blockStateDetails *BlockStateDetails) (*RequestConsensusPacketDetails, error) {
	requestPacketDetails := RequestConsensusPacketDetails{
		RequestProposal:       false,
		ValidatorProposalAcks: make([]common.Address, 0),
		ValidatorPrecommits:   make([]common.Address, 0),
	}
	blockRoundDetails := blockStateDetails.blockRoundMap[blockStateDetails.currentRound]

	if blockRoundDetails.state == BLOCK_STATE_WAITING_FOR_PROPOSAL {
		requestPacketDetails.RequestProposal = true
	} else if blockRoundDetails.state == BLOCK_STATE_WAITING_FOR_PROPOSAL_ACKS {
		for val, _ := range blockStateDetails.filteredValidatorsDepositMap {
			_, ok := blockRoundDetails.proposalAckPackets[val]
			if ok == false {
				requestPacketDetails.ValidatorProposalAcks = append(requestPacketDetails.ValidatorProposalAcks, val)
			}
		}
	} else if blockRoundDetails.state == BLOCK_STATE_WAITING_FOR_PRECOMMITS {
		for val, _ := range blockStateDetails.filteredValidatorsDepositMap {
			_, ok := blockRoundDetails.proposalAckPackets[val]
			if ok == false {
				requestPacketDetails.ValidatorProposalAcks = append(requestPacketDetails.ValidatorProposalAcks, val)
			}
		}

		for val, _ := range blockStateDetails.filteredValidatorsDepositMap {
			_, ok := blockRoundDetails.precommitPackets[val]
			if ok == false {
				requestPacketDetails.ValidatorPrecommits = append(requestPacketDetails.ValidatorPrecommits, val)
			}
		}
	} else if blockRoundDetails.state == BLOCK_STATE_WAITING_FOR_COMMITS {
		for val, _ := range blockStateDetails.filteredValidatorsDepositMap {
			_, ok := blockRoundDetails.proposalAckPackets[val]
			if ok == false {
				requestPacketDetails.ValidatorProposalAcks = append(requestPacketDetails.ValidatorProposalAcks, val)
			}
		}

		for val, _ := range blockStateDetails.filteredValidatorsDepositMap {
			_, ok := blockRoundDetails.precommitPackets[val]
			if ok == false {
				requestPacketDetails.ValidatorPrecommits = append(requestPacketDetails.ValidatorPrecommits, val)
			}
		}

		for val, _ := range blockStateDetails.filteredValidatorsDepositMap {
			_, ok := blockRoundDetails.commitPackets[val]
			if ok == false {
				requestPacketDetails.ValidatorCommits = append(requestPacketDetails.ValidatorCommits, val)
			}
		}
	} else {
		return nil, errors.New("unknown state")
	}

	return &requestPacketDetails, nil
}

func (cph *ConsensusHandler) requestConsensusData(blockStateDetails *BlockStateDetails) error {
	cph.p2pLock.Lock()
	defer cph.p2pLock.Unlock()

	dataToHash := append(blockStateDetails.parentHash.Bytes())
	digestHash := crypto.Keccak256(dataToHash)
	var hash common.Hash
	hash.SetBytes(digestHash)

	lastSent, ok := cph.packetHashLastSentMap[hash]
	if ok == false {
		cph.packetHashLastSentMap[hash] = time.Now()
		log.Debug("requestConsensusData packet", "hash", hash)
	} else {
		elapsed := Elapsed(lastSent)
		if elapsed > BROADCAST_RESEND_DELAY*3 {
			cph.packetHashLastSentMap[hash] = time.Now()
			log.Debug("requestConsensusData packet", "hash", hash)
		} else {
			log.Debug("Skipping requestConsensusData packet", "hash", hash)
			return nil
		}
	}

	elapsed := Elapsed(blockStateDetails.initTime)
	if elapsed < BLOCK_TIMEOUT_MS {
		return nil
	}

	elapsed = Elapsed(cph.lastRequestConsensusDataTime)
	if elapsed < CONSENSUS_DATA_REQUEST_RESEND_DELAY {
		return nil
	}
	cph.lastRequestConsensusDataTime = time.Now()

	log.Debug("requestConsensusData 1")
	requestPacketDetails, err := cph.getRequestConsensusDataPacket(blockStateDetails)
	if err != nil {
		return err
	}

	data, err := rlp.EncodeToBytes(requestPacketDetails)
	if err != nil {
		return err
	}

	packet := eth.RequestConsensusDataPacket{}

	packet.RequestData = make([]byte, len(data))
	copy(packet.RequestData, data)
	packet.ParentHash = blockStateDetails.parentHash

	go cph.p2pHandler.RequestConsensusData(&packet)

	return nil
}

func (cph *ConsensusHandler) cleanupBlockState() {
	var toRemove []common.Hash
	for key, blockStateDetails := range cph.blockStateDetailsMap {
		if blockStateDetails.parentHash.IsEqualTo(cph.currentParentHash) {
			continue
		}

		if Elapsed(blockStateDetails.initTime) >= BLOCK_CLEANUP_TIME_MS {
			toRemove = append(toRemove, key)
		}
	}
	for _, key := range toRemove {
		delete(cph.blockStateDetailsMap, key)
	}
}

func (cph *ConsensusHandler) HandleRequestConsensusDataPacket(packet *eth.RequestConsensusDataPacket) ([]*eth.ConsensusPacket, error) {

	cph.outerPacketLock.Lock()
	defer cph.outerPacketLock.Unlock()

	cph.innerPacketLock.Lock()
	defer cph.innerPacketLock.Unlock()

	if packet == nil || packet.RequestData == nil || len(packet.RequestData) == 0 {
		return nil, errors.New("invalid request consensus data packet")
	}

	if cph.initialized == false || HasExceededTimeThreshold(cph.initTime, STARTUP_DELAY_MS) == false {
		return nil, errors.New("received request for consensus packet, but consensus is not ready yet")
	}

	requestDetails := RequestConsensusPacketDetails{}

	err := rlp.DecodeBytes(packet.RequestData, &requestDetails)
	if err != nil {
		log.Debug("handleProposeTransactionsPacket8", "err", err)
		return nil, err
	}

	blockStateDetails, ok := cph.blockStateDetailsMap[packet.ParentHash]
	if ok == false {
		return nil, UnknownParentHashErr
	}

	var packets []*eth.ConsensusPacket
	packets = make([]*eth.ConsensusPacket, 0)

	var r byte
	proposalCount := 0
	ackCount := 0
	precommitCount := 0
	commitCount := 0
	for r = 1; r <= blockStateDetails.currentRound; r++ {
		blockRoundDetails := blockStateDetails.blockRoundMap[r]

		if blockRoundDetails.state >= BLOCK_STATE_WAITING_FOR_PROPOSAL_ACKS && blockRoundDetails.proposalPacket != nil {
			packets = append(packets, blockRoundDetails.proposalPacket)
			proposalCount = proposalCount + 1
		}

		if blockRoundDetails.state >= BLOCK_STATE_WAITING_FOR_PROPOSAL_ACKS {
			for _, pkt := range blockRoundDetails.proposalAckPackets {
				packets = append(packets, pkt)
				ackCount = ackCount + 1
			}
		}

		if blockRoundDetails.state >= BLOCK_STATE_WAITING_FOR_PRECOMMITS {
			for _, pkt := range blockRoundDetails.precommitPackets {
				packets = append(packets, pkt)
				precommitCount = precommitCount + 1
			}
		}

		if blockRoundDetails.state >= BLOCK_STATE_WAITING_FOR_COMMITS {
			for _, pkt := range blockRoundDetails.commitPackets {
				packets = append(packets, pkt)
				commitCount = commitCount + 1
			}
		}
	}

	log.Debug("HandleRequestConsensusDataPacket", "ParentHash", packet.ParentHash, "count", len(packets), "proposalCount", proposalCount, "ackCount", ackCount, "precommitCount", precommitCount, "commitCount", commitCount)

	return packets, nil
}

func getNilVoteProposalHash(parentHash common.Hash, round byte) common.Hash {
	return crypto.Keccak256Hash(parentHash.Bytes(), []byte("proposal"), ZERO_HASH.Bytes(), []byte{round}, []byte{byte(VOTE_TYPE_NIL)})
}

func getCommitHash(precommitHash common.Hash) common.Hash {
	return crypto.Keccak256Hash(precommitHash.Bytes())
}

func getOkVotePreCommitHash(parentHash common.Hash, proposalHash common.Hash, round byte) common.Hash {
	return crypto.Keccak256Hash(parentHash.Bytes(), proposalHash.Bytes(), []byte{round}, []byte{byte(VOTE_TYPE_OK)})
}

func getNilVotePreCommitHash(parentHash common.Hash, round byte) common.Hash {
	return crypto.Keccak256Hash(parentHash.Bytes(), []byte("precommit"), ZERO_HASH.Bytes(), []byte{round}, []byte{byte(VOTE_TYPE_NIL)})
}

func (cph *ConsensusHandler) LogIncomingPacketStats() {
	cph.packetStats.TotalIncomingPacketCount = cph.packetStats.TotalIncomingPacketCount + 1
	log.Debug("LogIncomingPacketStats", "TotalIncomingPacketCount", cph.packetStats.TotalIncomingPacketCount)
}

func (cph *ConsensusHandler) SetLatestBlockNumber(number uint64) {
	cph.latestBlockMutex.Lock()
	defer cph.latestBlockMutex.Unlock()
	cph.latestBlockNumber = number
}

func (cph *ConsensusHandler) GetLatestBlockNumber() uint64 {
	cph.latestBlockMutex.Lock()
	defer cph.latestBlockMutex.Unlock()
	return cph.latestBlockNumber
}

func (cph *ConsensusHandler) OnPeerConnected(peerId string) error {
	log.Debug("OnPeerConnected", "peerId", peerId)
	cph.peerHandler.OnPeerConnected(peerId)
	return nil
}

func (cph *ConsensusHandler) OnPeerDisconnected(peerId string) error {
	log.Debug("OnPeerDisconnected", "peerId", peerId)
	cph.peerHandler.OnPeerConnected(peerId) //todo: fix bug
	return nil
}

func (cph *ConsensusHandler) SetP2PHandler(handler *handler.P2PHandler, localPeerId string) {
	cph.p2pHandler = handler
	cph.peerHandler.SetP2PHandler(handler, localPeerId)
}

func (cph *ConsensusHandler) ShouldRebroadCast(packet *eth.ConsensusPacket, fromPeerId string) bool {
	if packet == nil || packet.Signature == nil || packet.ConsensusData == nil || len(packet.Signature) == 0 || len(packet.ConsensusData) == 0 {
		return false
	}

	var startIndex int
	if packet.ConsensusData[0] >= MinConsensusNetworkProtocolVersion {
		startIndex = 2
	} else {
		startIndex = 1
	}
	if len(packet.ConsensusData) < startIndex {
		return false
	}

	packetType := ConsensusPacketType(packet.ConsensusData[startIndex-1])

	if packetType < CONSENSUS_PACKET_TYPE_PROPOSE_BLOCK || packetType > CONSENSUS_PACKET_TYPE_COMMIT_BLOCK {
		return false
	}

	return true
}
