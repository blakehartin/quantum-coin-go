package cryptobase

import (
	"testing"

	"github.com/quantumcoinproject/quantum-coin-go/crypto"
	"github.com/quantumcoinproject/quantum-coin-go/defaults"
)

var allSigAlgIDs = []crypto.SignatureAlgorithmType{
	crypto.DILITHIUM_ED25519_SPHINCS_COMPACT_ID,
	crypto.DILITHIUM_ED25519_SPHINCS_FULL_ID,
	crypto.MLDSA_ED25519_SLHDSA_COMPACT_ID,
	crypto.MLDSA_ED25519_SLHDSA_FULL_ID,
	crypto.MLDSA_ED25519_SLHDSA_5_ID,
}

func resetBreakglassForTest(t *testing.T) {
	t.Helper()
	// TestValidationAlg leaves crypto breakglass set; start from a clean state.
	if err := defaults.SetCryptoBreakGlassBlock(0); err != nil {
		t.Fatalf("reset crypto breakglass: %v", err)
	}
	if err := defaults.SetValidatorBreakglassBlock(0); err != nil {
		t.Fatalf("reset validator breakglass: %v", err)
	}
	t.Cleanup(func() {
		_ = defaults.SetCryptoBreakGlassBlock(0)
		_ = defaults.SetValidatorBreakglassBlock(0)
	})
}

func txnAllowedMap(t *testing.T, blocks []uint64) map[uint64]map[crypto.SignatureAlgorithmType]bool {
	out := make(map[uint64]map[crypto.SignatureAlgorithmType]bool)
	for _, bn := range blocks {
		out[bn] = make(map[crypto.SignatureAlgorithmType]bool)
		for _, id := range allSigAlgIDs {
			ok, err := DynamicSigVerifier.IsSignatureTypeAllowedForTxn(bn, []byte{byte(id)})
			if err != nil {
				t.Fatalf("IsSignatureTypeAllowedForTxn(%d, %d): %v", bn, id, err)
			}
			out[bn][id] = ok
		}
	}
	return out
}

// TestValidatorBreakglassTxnRulesUnchanged: under validator breakglass only, the allowed
// transaction signature types are identical to the unset case, on both sides of
// SigAlgSwitchBlock, while consensus validation switches to MLDSA full.
func TestValidatorBreakglassTxnRulesUnchanged(t *testing.T) {
	resetBreakglassForTest(t)
	sw := defaults.DefaultConfig.PosConfig.SigAlgSwitchBlock
	blocks := []uint64{sw - 1, sw, sw + 1, sw + 1000}

	want := txnAllowedMap(t, blocks)
	if err := defaults.SetValidatorBreakglassBlock(sw); err != nil {
		t.Fatalf("set: %v", err)
	}
	got := txnAllowedMap(t, blocks)
	for _, bn := range blocks {
		for _, id := range allSigAlgIDs {
			if got[bn][id] != want[bn][id] {
				t.Fatalf("txn rule changed at block %d alg %d: got %v want %v", bn, id, got[bn][id], want[bn][id])
			}
		}
	}

	testSigAlg(t, sw-1, crypto.DILITHIUM_ED25519_SPHINCS_COMPACT_ID)
	testSigAlg(t, sw, crypto.MLDSA_ED25519_SLHDSA_FULL_ID)
	testSigAlg(t, sw+1000, crypto.MLDSA_ED25519_SLHDSA_FULL_ID)
}

// TestValidatorBreakglassPrecedence: validator N1 < crypto N2. In [N1, N2) only consensus
// changes; from N2 crypto breakglass rules apply in full.
func TestValidatorBreakglassPrecedence(t *testing.T) {
	resetBreakglassForTest(t)
	n1 := defaults.DefaultConfig.PosConfig.SigAlgSwitchBlock + 100
	n2 := n1 + 100

	unset := txnAllowedMap(t, []uint64{n1, n2})
	if err := defaults.SetValidatorBreakglassBlock(n1); err != nil {
		t.Fatalf("set validator: %v", err)
	}
	if err := defaults.SetCryptoBreakGlassBlock(n2); err != nil {
		t.Fatalf("set crypto: %v", err)
	}

	testSigAlg(t, n1-1, crypto.MLDSA_ED25519_SLHDSA_COMPACT_ID)
	testSigAlg(t, n1, crypto.MLDSA_ED25519_SLHDSA_FULL_ID)
	testSigAlg(t, n2, crypto.MLDSA_ED25519_SLHDSA_FULL_ID)

	if got := defaults.GetMaxGasLimit(n1); got != defaults.GetMaxGasLimit(n2) {
		t.Fatalf("gas ceiling differs between validator (%d) and crypto (%d) breakglass", got, defaults.GetMaxGasLimit(n2))
	}

	got := txnAllowedMap(t, []uint64{n1, n2})
	for _, id := range allSigAlgIDs {
		if got[n1][id] != unset[n1][id] {
			t.Fatalf("txn rule changed in validator-only range, alg %d", id)
		}
		wantCrypto := id == crypto.MLDSA_ED25519_SLHDSA_FULL_ID || id == crypto.MLDSA_ED25519_SLHDSA_5_ID
		if got[n2][id] != wantCrypto {
			t.Fatalf("crypto breakglass txn rule at %d alg %d: got %v want %v", n2, id, got[n2][id], wantCrypto)
		}
	}
}

// TestValidatorBreakglassFullLengthsMatch: blockverifier's existing crypto breakglass
// length check uses SigAlgHybridEdsFull while consensus validates with MLDSA full.
func TestValidatorBreakglassFullLengthsMatch(t *testing.T) {
	if SigAlgHybridEdsFull.SignatureWithPublicKeyLength() != SigAlgHybridMlDsaEddsaSlhDsaFull.SignatureWithPublicKeyLength() {
		t.Fatalf("full signature lengths differ: %d vs %d",
			SigAlgHybridEdsFull.SignatureWithPublicKeyLength(), SigAlgHybridMlDsaEddsaSlhDsaFull.SignatureWithPublicKeyLength())
	}
}
