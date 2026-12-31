package proofofstake

import (
	"math/big"
	"sync"
	"testing"
	"time"

	"github.com/quantumcoinproject/quantum-coin-go/common"
	"github.com/quantumcoinproject/quantum-coin-go/crypto"
	"github.com/quantumcoinproject/quantum-coin-go/crypto/cryptobase"
	"github.com/quantumcoinproject/quantum-coin-go/defaults"
	"github.com/quantumcoinproject/quantum-coin-go/eth/protocols/eth"
	"github.com/quantumcoinproject/quantum-coin-go/rlp"
)

// stopStrayTestPackets makes MockP2PHandler drop packets still being re-broadcast by the
// handlers of a finished test (their block number no longer matches the current one).
// It must run before the breakglass flags are reset: otherwise a stray full-signed
// packet can be checked against compact rules and hit panic("unexpected").
func stopStrayTestPackets() {
	if CurrentConsensusTest != nil {
		CurrentConsensusTest.TEST_CONSENSUS_BLOCK_NUMBER = 0
	}
}

// setupValidatorBreakglassForTest enables validator breakglass at blockNumber for the
// duration of t, and asserts on cleanup that the node signing mode was not changed.
func setupValidatorBreakglassForTest(t *testing.T, blockNumber uint64) {
	if err := defaults.SetCryptoBreakGlassBlock(0); err != nil {
		t.Fatalf("reset crypto breakglass: %v", err)
	}
	if err := defaults.SetValidatorBreakglassBlock(0); err != nil {
		t.Fatalf("reset validator breakglass: %v", err)
	}
	if err := defaults.SetValidatorBreakglassBlock(blockNumber); err != nil {
		t.Fatalf("set validator breakglass: %v", err)
	}
	signingMode := defaults.GetSigningMode()
	t.Cleanup(func() {
		time.Sleep(10 * time.Second) // let async BroadcastConsensusData goroutines drain
		stopStrayTestPackets()
		if err := defaults.SetValidatorBreakglassBlock(0); err != nil {
			t.Errorf("reset validator breakglass: %v", err)
		}
		if got := defaults.GetSigningMode(); got != signingMode {
			t.Errorf("validator breakglass changed signing mode: got %d, want %d", got, signingMode)
		}
	})
	if defaults.IsValidatorBreakglassMode(blockNumber) == false || shouldSignFull(blockNumber) == false {
		t.Fatalf("validator breakglass not active at %d", blockNumber)
	}
	if defaults.IsCryptoBreakglassMode(blockNumber) {
		t.Fatalf("validator breakglass must not enable crypto breakglass")
	}
	if cryptobase.GetSigAlgForValidation(blockNumber).GetSigAlgType() != crypto.MLDSA_ED25519_SLHDSA_FULL_ID {
		t.Fatalf("validator breakglass: unexpected validation sigalg")
	}
}

// setupCryptoBreakglassForTest enables crypto breakglass at blockNumber for the duration
// of t, restoring the signing mode it forces on cleanup.
func setupCryptoBreakglassForTest(t *testing.T, blockNumber uint64) {
	if err := defaults.SetValidatorBreakglassBlock(0); err != nil {
		t.Fatalf("reset validator breakglass: %v", err)
	}
	if err := defaults.SetCryptoBreakGlassBlock(0); err != nil {
		t.Fatalf("reset crypto breakglass: %v", err)
	}
	if err := defaults.SetCryptoBreakGlassBlock(blockNumber); err != nil {
		t.Fatalf("set crypto breakglass: %v", err)
	}
	t.Cleanup(func() {
		time.Sleep(10 * time.Second) // let async BroadcastConsensusData goroutines drain
		stopStrayTestPackets()
		if err := defaults.SetCryptoBreakGlassBlock(0); err != nil {
			t.Errorf("reset crypto breakglass: %v", err)
		}
		defaults.SetCryptoSigningMode(byte(crypto.DILITHIUM_ED25519_SPHINCS_COMPACT_ID))
	})
	if shouldSignFull(blockNumber) == false {
		t.Fatalf("crypto breakglass not active at %d", blockNumber)
	}
}

// TestPacketHandler_validator_breakglass mirrors TestPacketHandler_breakglass with
// validator (consensus-only) breakglass.
func TestPacketHandler_validator_breakglass(t *testing.T) {
	breakglassBlock := uint64(5000002)
	setupValidatorBreakglassForTest(t, breakglassBlock)
	for i := 1; i <= TEST_ITERATIONS; i++ {
		testPacketHandler_basic(4, breakglassBlock, t)
	}
}

// TestPacketHandler_offline_validator_block_full_sign_validator_breakglass mirrors
// TestPacketHandler_offline_validator_block_full_sign_breakglass with validator breakglass.
func TestPacketHandler_offline_validator_block_full_sign_validator_breakglass(t *testing.T) {
	breakglassBlock := uint64(10000003)
	setupValidatorBreakglassForTest(t, breakglassBlock)
	for i := 1; i <= TEST_ITERATIONS; i++ {
		testPacketHandler_basic(4, breakglassBlock, t)
	}
}

// TestParseConsensusPacket_ValidatorBreakglass: with validator breakglass active, block
// verification rejects compact-signed consensus packets and accepts MLDSA full ones;
// below the breakglass block, compact-signed packets are still accepted.
func TestParseConsensusPacket_ValidatorBreakglass(t *testing.T) {
	breakglassBlock := defaults.DefaultConfig.PosConfig.GasV3StartBlock + 10
	if err := defaults.SetCryptoBreakGlassBlock(0); err != nil {
		t.Fatalf("reset crypto breakglass: %v", err)
	}
	if err := defaults.SetValidatorBreakglassBlock(0); err != nil {
		t.Fatalf("reset validator breakglass: %v", err)
	}
	if err := defaults.SetValidatorBreakglassBlock(breakglassBlock); err != nil {
		t.Fatalf("set validator breakglass: %v", err)
	}
	t.Cleanup(func() {
		if err := defaults.SetValidatorBreakglassBlock(0); err != nil {
			t.Errorf("reset validator breakglass: %v", err)
		}
	})

	key, err := cryptobase.SigAlg.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	validator := cryptobase.SigAlgHybridMlDsaEddsaSlhDsaFull.PublicKeyToAddressNoError(&key.PublicKey)
	valMap := map[common.Address]*big.Int{validator: big.NewInt(1)}
	valDetails := map[common.Address]*ValidatorDetailsV2{}
	parentHash := randHash()

	ackData, err := rlp.EncodeToBytes(&ProposalAckDetails{ProposalHash: randHash(), ProposalAckVoteType: VOTE_TYPE_OK, Round: 1})
	if err != nil {
		t.Fatalf("encode ack: %v", err)
	}
	consensusData := append([]byte{ConsensusNetworkProtocolVersion, byte(CONSENSUS_PACKET_TYPE_ACK_BLOCK_PROPOSAL)}, ackData...)
	digest := crypto.Keccak256(append(parentHash.Bytes(), consensusData...))

	compactSig, err := cryptobase.DynamicSign.SignSigAlg(digest, key, byte(crypto.MLDSA_ED25519_SLHDSA_COMPACT_ID))
	if err != nil {
		t.Fatalf("compact sign: %v", err)
	}
	fullSig, err := cryptobase.DynamicSign.SignWithContext(digest, key, FULL_SIGN_CONTEXT_V2)
	if err != nil {
		t.Fatalf("full sign: %v", err)
	}

	run := func(sig []byte, blockNumber uint64) *PacketParseResult {
		pkt := &eth.ConsensusPacket{ParentHash: parentHash, ConsensusData: consensusData, Signature: sig}
		var wg sync.WaitGroup
		ch := make(chan *PacketParseResult, 1)
		wg.Add(1)
		go ParseConsensusPacket(&wg, parentHash, pkt, valMap, blockNumber, &valDetails, common.Hash{}, map[byte]common.Address{}, ch)
		res := <-ch
		wg.Wait()
		return res
	}

	if res := run(compactSig, breakglassBlock); res.err == nil || res.err.Error() != "invalid validator breakglass signature length" {
		t.Fatalf("compact-signed packet at breakglass block: want validator breakglass length error, got %v", res.err)
	}
	if res := run(fullSig, breakglassBlock); res.err != nil || res.validator != validator {
		t.Fatalf("full-signed packet at breakglass block: err %v, validator %v (want %v)", res.err, res.validator, validator)
	}
	if res := run(compactSig, breakglassBlock-1); res.err != nil || res.validator != validator {
		t.Fatalf("compact-signed packet below breakglass block: err %v, validator %v (want %v)", res.err, res.validator, validator)
	}
}
