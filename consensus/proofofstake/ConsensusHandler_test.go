package proofofstake

import (
	"bytes"
	"errors"
	"fmt"
	"math/big"
	"math/rand"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quantumcoinproject/quantum-coin-go/accounts"
	"github.com/quantumcoinproject/quantum-coin-go/common"
	"github.com/quantumcoinproject/quantum-coin-go/crypto"
	"github.com/quantumcoinproject/quantum-coin-go/crypto/cryptobase"
	"github.com/quantumcoinproject/quantum-coin-go/crypto/signaturealgorithm"
	"github.com/quantumcoinproject/quantum-coin-go/defaults"
	"github.com/quantumcoinproject/quantum-coin-go/eth/protocols/eth"
	"github.com/quantumcoinproject/quantum-coin-go/log"
	"github.com/quantumcoinproject/quantum-coin-go/params"
	"github.com/quantumcoinproject/quantum-coin-go/rlp"
)

const TEST_ITERATIONS int = 1

type ConsensusTest struct {
	waitLock                    sync.Mutex
	waitMap                     map[common.Address]bool
	packetDropCount             int32
	packetSentCount             int32
	TEST_CONSENSUS_BLOCK_NUMBER uint64
	MaxWaitCount                int
	HandlerLock                 sync.Mutex
	wgPacket                    sync.WaitGroup
	testName                    string
}

var CurrentConsensusTest *ConsensusTest

var ConsensusTestLock sync.Mutex

func NewConsensusTest(numKeys int, blockNumber uint64, testName string) (vm *ValidatorManager, mockp2pManager *MockP2PManager, validatorMap *map[common.Address]*big.Int, validatorDetailsMap *map[common.Address]*ValidatorDetailsV2) {
	ConsensusTestLock.Lock()
	defer ConsensusTestLock.Unlock()
	CurrentConsensusTest = &ConsensusTest{
		MaxWaitCount:                20,
		TEST_CONSENSUS_BLOCK_NUMBER: blockNumber,
		testName:                    testName,
	}
	return CurrentConsensusTest.Initialize(numKeys)
}

type ValidatorDetailsTest struct {
	balance *big.Int
	key     *signaturealgorithm.PrivateKey
}

type ValidatorManager struct {
	valMap map[common.Address]*ValidatorDetailsTest
}

type MockP2PManager struct {
	packetMutex                     sync.Mutex
	txnMapMutex                     sync.Mutex
	mockP2pHandlers                 map[common.Address]*MockP2PHandler
	blockPacketValidatorMap         map[common.Address]bool
	blockPacketsBetweenValidatorMap map[common.Hash]bool
	txnFinalize                     map[common.Hash]bool
}

type MockNetworkDetails struct {
	packetLoss int
	latencyMs  int
}

type MockP2PHandler struct {
	mockLock         sync.Mutex
	mockP2pManager   *MockP2PManager
	validator        common.Address
	validatorTxns    []common.Hash
	consensusHandler *ConsensusHandler
	validatorDetails *ValidatorDetailsTest
	networkDetails   MockNetworkDetails
	localPeerId      string
	consensusTest    *ConsensusTest
}

func (m *MockP2PManager) DoesFinalizedTransactionExistFn(txnHash common.Hash) (bool, error) {
	m.txnMapMutex.Lock()
	defer m.txnMapMutex.Unlock()

	exists, ok := m.txnFinalize[txnHash]
	return exists && ok, nil
}

func getBlockConsensusContext(key string, blockHash common.Hash) ([32]byte, error) {
	return common.HexToHash("0x1"), nil
}

func (m *MockP2PManager) GetBlockConsensusContext(key string, blockHash common.Hash) ([32]byte, error) {
	return getBlockConsensusContext(key, blockHash)
}

func (m *MockP2PManager) SetTransactionFinalizeState(txnHash common.Hash, state bool) {
	m.txnMapMutex.Lock()
	defer m.txnMapMutex.Unlock()

	m.txnFinalize[txnHash] = state
}

func (m *MockP2PManager) BlockPacketsBetweenValidators(val1 common.Address, val2 common.Address) {
	m.packetMutex.Lock()
	defer m.packetMutex.Unlock()
	hash1 := crypto.Keccak256Hash(val1.Bytes(), val2.Bytes())
	hash2 := crypto.Keccak256Hash(val2.Bytes(), val1.Bytes())
	m.blockPacketsBetweenValidatorMap[hash1] = true
	m.blockPacketsBetweenValidatorMap[hash2] = true
}

func (m *MockP2PManager) UnblockPacketsBetweenValidators(val1 common.Address, val2 common.Address) {
	m.packetMutex.Lock()
	defer m.packetMutex.Unlock()
	hash1 := crypto.Keccak256Hash(val1.Bytes(), val2.Bytes())
	hash2 := crypto.Keccak256Hash(val2.Bytes(), val1.Bytes())
	m.blockPacketsBetweenValidatorMap[hash1] = false
	m.blockPacketsBetweenValidatorMap[hash2] = false
}

func (m *MockP2PManager) ArePacketsBetweenValidatorsBlocked(val1 common.Address, val2 common.Address) bool {
	m.packetMutex.Lock()
	defer m.packetMutex.Unlock()
	hash1 := crypto.Keccak256Hash(val1.Bytes(), val2.Bytes())
	hash2 := crypto.Keccak256Hash(val2.Bytes(), val1.Bytes())
	ok1 := m.blockPacketsBetweenValidatorMap[hash1]
	ok2 := m.blockPacketsBetweenValidatorMap[hash2]

	if ok1 || ok2 {
		return true
	}

	return false
}

func (m *MockP2PManager) DeleteAllPacketBlocks() bool {
	m.packetMutex.Lock()
	defer m.packetMutex.Unlock()

	var hashKeys []common.Hash
	for k := range m.blockPacketsBetweenValidatorMap {
		hashKeys = append(hashKeys, k)
	}
	for _, k := range hashKeys {
		delete(m.blockPacketsBetweenValidatorMap, k)
	}

	var addrKeys []common.Address
	for k := range m.blockPacketValidatorMap {
		addrKeys = append(addrKeys, k)
	}
	for _, k := range addrKeys {
		delete(m.blockPacketValidatorMap, k)
	}

	return false
}

func (m *MockP2PManager) BlockValidatorPackets(val common.Address) {
	m.packetMutex.Lock()
	defer m.packetMutex.Unlock()
	m.blockPacketValidatorMap[val] = true
}

func (m *MockP2PManager) UnblockValidatorPackets(val common.Address) {
	m.packetMutex.Lock()
	defer m.packetMutex.Unlock()
	m.blockPacketValidatorMap[val] = false
}

func (m *MockP2PManager) IsValidatorPacketsBlocked(val common.Address) bool {
	m.packetMutex.Lock()
	defer m.packetMutex.Unlock()
	return m.blockPacketValidatorMap[val]
}

func (ct *ConsensusTest) getSigner(packet *eth.ConsensusPacket) (common.Address, error) {
	dataToVerify := append(packet.ParentHash.Bytes(), packet.ConsensusData...)
	digestHash := crypto.Keccak256(dataToVerify)

	var startIndex int
	if packet.ConsensusData[0] >= MinConsensusNetworkProtocolVersion {
		startIndex = 2
	} else {
		startIndex = 1
	}
	sigAlg := cryptobase.GetSigAlgForValidation(ct.TEST_CONSENSUS_BLOCK_NUMBER)

	packetType := ConsensusPacketType(packet.ConsensusData[startIndex-1])
	isBreakGlass := defaults.IsCryptoBreakglassMode(ct.TEST_CONSENSUS_BLOCK_NUMBER)
	if !isBreakGlass && defaults.IsValidatorBreakglassMode(ct.TEST_CONSENSUS_BLOCK_NUMBER) {
		isBreakGlass = true
	}
	if isBreakGlass || (packetType == CONSENSUS_PACKET_TYPE_PROPOSE_BLOCK && len(packet.Signature) != sigAlg.SignatureWithPublicKeyLength()) {
		log.Info("getSigner shouldSignFull", "sigAlg", sigAlg.SignatureName(), "IsCryptoBreakglassMode", isBreakGlass,
			"len(packet.Signature)", len(packet.Signature), "sigAlg.SignatureWithPublicKeyLength()", sigAlg.SignatureWithPublicKeyLength(), "name", sigAlg.SignatureName(),
			"testBlock", ct.TEST_CONSENSUS_BLOCK_NUMBER, "curr test block", CurrentConsensusTest.TEST_CONSENSUS_BLOCK_NUMBER, "test name", ct.testName)
		var signContext []byte
		if ct.TEST_CONSENSUS_BLOCK_NUMBER < defaults.DefaultConfig.PosConfig.SigAlgSwitchBlock {
			signContext = FULL_SIGN_CONTEXT
		} else {
			signContext = FULL_SIGN_CONTEXT_V2
		}
		pubKey, err := sigAlg.PublicKeyFromSignatureWithContext(digestHash, packet.Signature, signContext)
		if err != nil {
			log.Info("a1", "err", err, "signContext", signContext,
				"testBlock", ct.TEST_CONSENSUS_BLOCK_NUMBER, "curr test block", CurrentConsensusTest.TEST_CONSENSUS_BLOCK_NUMBER, "test name", ct.testName)
			return ZERO_ADDRESS, err
		}
		if cryptobase.DynamicSigVerifier.VerifyWithContext(pubKey.PubData, digestHash, packet.Signature, signContext) == false {
			log.Info("a2",
				"testBlock", ct.TEST_CONSENSUS_BLOCK_NUMBER, "curr test block", CurrentConsensusTest.TEST_CONSENSUS_BLOCK_NUMBER, "test name", ct.testName)
			return ZERO_ADDRESS, InvalidPacketErr
		}

		validator, err := sigAlg.PublicKeyToAddress(pubKey)
		if err != nil {
			log.Info("a3", "err", err, "isBreakGlass", isBreakGlass,
				"testBlock", ct.TEST_CONSENSUS_BLOCK_NUMBER, "curr test block", CurrentConsensusTest.TEST_CONSENSUS_BLOCK_NUMBER, "test name", ct.testName)
			return ZERO_ADDRESS, err
		}

		return validator, nil
	} else {
		log.Debug("getSigner other", "sigAlg", sigAlg.SignatureName(),
			"testBlock", ct.TEST_CONSENSUS_BLOCK_NUMBER, "curr test block", CurrentConsensusTest.TEST_CONSENSUS_BLOCK_NUMBER, "test name", ct.testName)
		pubKey, err := sigAlg.PublicKeyFromSignature(digestHash, packet.Signature)
		if err != nil {
			log.Info("a4", "err", err, "len", len(packet.Signature), "packetType", packetType, "packet.ParentHash", packet.ParentHash,
				"getTestParentHash", getTestParentHash(ct.TEST_CONSENSUS_BLOCK_NUMBER), "startIndex", startIndex,
				"testBlock", ct.TEST_CONSENSUS_BLOCK_NUMBER, "curr test block", CurrentConsensusTest.TEST_CONSENSUS_BLOCK_NUMBER, "test name", ct.testName)
			return ZERO_ADDRESS, err
		}
		if sigAlg.Verify(pubKey.PubData, digestHash, packet.Signature) == false {
			log.Info("a5",
				"testBlock", ct.TEST_CONSENSUS_BLOCK_NUMBER, "curr test block", CurrentConsensusTest.TEST_CONSENSUS_BLOCK_NUMBER, "test name", ct.testName)
			return ZERO_ADDRESS, InvalidPacketErr
		}

		validator, err := sigAlg.PublicKeyToAddress(pubKey)
		if err != nil {
			log.Info("a6", "err", err,
				"testBlock", ct.TEST_CONSENSUS_BLOCK_NUMBER, "curr test block", CurrentConsensusTest.TEST_CONSENSUS_BLOCK_NUMBER, "test name", ct.testName)
			return ZERO_ADDRESS, err
		}

		return validator, nil
	}
}

func (p *MockP2PHandler) SendConsensusPacket(peerList []string, packet *eth.ConsensusPacket) error {
	return nil
}

func (p *MockP2PHandler) GetLocalPeerId() string {
	return p.localPeerId
}

func (p *MockP2PHandler) BroadcastConsensusData(packet *eth.ConsensusPacket) error {
	left := p.consensusTest.TEST_CONSENSUS_BLOCK_NUMBER
	right := CurrentConsensusTest.TEST_CONSENSUS_BLOCK_NUMBER
	if left != right {
		//fmt.Println("BroadcastConsensusData left", left, "right", right)
		return nil
	}

	pHash := getTestParentHash(p.consensusTest.TEST_CONSENSUS_BLOCK_NUMBER)
	if pHash.IsEqualTo(packet.ParentHash) == false {
		fmt.Println("BroadcastConsensusData mismatch", "pHash", pHash, "isEqualTo", packet.ParentHash)
		return nil
	}
	p.consensusTest.HandlerLock.Lock()

	p.consensusTest.wgPacket.Add(1)
	defer p.consensusTest.wgPacket.Done()
	handlers := p.mockP2pManager.mockP2pHandlers
	p.consensusTest.HandlerLock.Unlock()

	for _, val := range handlers {
		handler := val.consensusHandler
		if bytes.Compare(handler.account.Address.Bytes(), p.validator.Bytes()) != 0 {
			if p.networkDetails.packetLoss > 0 {
				r := rand.Intn(100)
				if r <= p.networkDetails.packetLoss {
					atomic.AddInt32(&p.consensusTest.packetDropCount, 1)
					continue
				}
				atomic.AddInt32(&p.consensusTest.packetSentCount, 1)
			}
			handler := val.consensusHandler
			if p.mockP2pManager.IsValidatorPacketsBlocked(handler.account.Address) {
				continue
			}
			signer, err := p.consensusTest.getSigner(packet)
			if err != nil {
				log.Error("getSigner error", "error", err, "TEST_CONSENSUS_BLOCK_NUMBER", p.consensusTest.TEST_CONSENSUS_BLOCK_NUMBER)
				if defaults.IsValidatorBreakglassMode(p.consensusTest.TEST_CONSENSUS_BLOCK_NUMBER) { //stray packets due to timing mismatch
					continue
				}
				if defaults.IsCryptoBreakglassMode(p.consensusTest.TEST_CONSENSUS_BLOCK_NUMBER) == false { //stray packets due to timing mismatch
					fmt.Println("TEST_CONSENSUS_BLOCK_NUMBER", p.consensusTest.TEST_CONSENSUS_BLOCK_NUMBER)
					panic("unexpected")
				}
				continue
			}
			if p.mockP2pManager.IsValidatorPacketsBlocked(signer) {
				continue
			}
			if p.mockP2pManager.ArePacketsBetweenValidatorsBlocked(handler.account.Address, p.validator) {
				continue
			}
			if p.mockP2pManager.ArePacketsBetweenValidatorsBlocked(handler.account.Address, signer) {
				continue
			}
			if p.mockP2pManager.ArePacketsBetweenValidatorsBlocked(p.validator, signer) {
				continue
			}
			err = handler.HandleConsensusPacket(packet, val.localPeerId)
			if err != nil {
				continue
			}
		}
	}

	//fmt.Println("packets dropped", packetDropCount, "packets sent", packetSentCount)
	return nil
}

func (p *MockP2PHandler) SetValidatorTransactions(txns []common.Hash) {
	p.mockLock.Lock()
	defer p.mockLock.Unlock()
	p.validatorTxns = make([]common.Hash, len(txns))
	for i := 0; i < len(txns); i++ {
		p.validatorTxns[i].CopyFrom(txns[i])
	}
}

func (p *MockP2PHandler) AppendValidatorTransactions(txns []common.Hash) {
	p.mockLock.Lock()
	defer p.mockLock.Unlock()
	p.validatorTxns = append(p.validatorTxns, txns...)
}

func (p *MockP2PHandler) GetValidatorTransactions() []common.Hash {
	p.mockLock.Lock()
	defer p.mockLock.Unlock()
	txns := make([]common.Hash, len(p.validatorTxns))
	for i := 0; i < len(txns); i++ {
		txns[i].CopyFrom(p.validatorTxns[i])
	}
	return txns
}

func (p *MockP2PHandler) RequestTransactions(txns []common.Hash) error {
	p.mockLock.Lock()
	defer p.mockLock.Unlock()

	for _, val := range p.mockP2pManager.mockP2pHandlers {
		handler := val.consensusHandler

		if handler.account.Address.IsEqualTo(p.validator) == false {
			if p.networkDetails.packetLoss > 0 {
				r := rand.Intn(100)
				if r <= p.networkDetails.packetLoss {
					continue
				}
			}
			val.AppendValidatorTransactions(txns)
		}
	}
	return nil
}

func (p *MockP2PHandler) RequestConsensusData(packet *eth.RequestConsensusDataPacket) error {
	//p.mockLock.Lock()
	//defer p.mockLock.Unlock()

	for _, val := range p.mockP2pManager.mockP2pHandlers {
		handler := val.consensusHandler

		if handler.account.Address.IsEqualTo(p.validator) == false {
			if p.networkDetails.packetLoss > 0 {
				r := rand.Intn(100)
				if r <= p.networkDetails.packetLoss {
					continue
				}
			}
			if p.mockP2pManager.IsValidatorPacketsBlocked(val.validator) {
				continue
			}
			if p.mockP2pManager.ArePacketsBetweenValidatorsBlocked(val.validator, p.validator) {
				continue
			}
			consensusPackets, err := handler.HandleRequestConsensusDataPacket(packet)
			if err != nil {
				return err
			}

			for _, pkt := range consensusPackets {
				p.consensusHandler.HandleConsensusPacket(pkt, val.localPeerId)
			}
		}
	}

	return nil
}

func NewValidatorManager(numKeys int) *ValidatorManager {
	valManager := &ValidatorManager{}
	valManager.valMap = make(map[common.Address]*ValidatorDetailsTest)

	for i := 0; i < numKeys; i++ {
		valKey, _ := cryptobase.SigAlg.GenerateKey()
		valAddress, _ := cryptobase.SigAlg.PublicKeyToAddress(&valKey.PublicKey)
		valManager.valMap[valAddress] = &ValidatorDetailsTest{
			key:     valKey,
			balance: params.EtherToWei(big.NewInt(500000000000)),
		}
	}

	return valManager
}

func (vm *ValidatorManager) SignDataSigAlg(account accounts.Account, mimeType string, data []byte, sigAlg byte) ([]byte, error) {
	val, ok := vm.valMap[account.Address]
	// If the key exists
	if ok == false {
		return nil, errors.New("validator does not exist " + account.Address.String())
	}

	hash := crypto.Keccak256(data)
	return cryptobase.DynamicSign.SignSigAlg(hash, val.key, sigAlg)
}

func (vm *ValidatorManager) SignDataWithContext(account accounts.Account, mimeType string, data []byte, context []byte) ([]byte, error) {
	val, ok := vm.valMap[account.Address]
	// If the key exists
	if ok == false {
		return nil, errors.New("validator does not exist " + account.Address.String())
	}

	hash := crypto.Keccak256(data)
	return cryptobase.DynamicSign.SignWithContext(hash, val.key, context)
}

func (vm *ValidatorManager) GetValidatorsFn(blockHash common.Hash) (map[common.Address]*big.Int, error) {
	valBalanceMap := make(map[common.Address]*big.Int)
	for addr, val := range vm.valMap {
		valBalanceMap[addr] = val.balance
	}

	return valBalanceMap, nil
}

func (vm *ValidatorManager) ListValidatorsAsMap(blockHash common.Hash) (map[common.Address]*ValidatorDetailsV2, error) {
	var valDetailsMap map[common.Address]*ValidatorDetailsV2
	valDetailsMap = make(map[common.Address]*ValidatorDetailsV2)
	for k, v := range vm.valMap {
		valDetails := &ValidatorDetailsV2{
			Validator:     k,
			Balance:       v.balance,
			NetBalance:    v.balance,
			LastNiLBlock:  big.NewInt(0),
			NilBlockCount: big.NewInt(0),
		}
		valDetailsMap[k] = valDetails
	}

	return valDetailsMap, nil
}

func (ct *ConsensusTest) Initialize(numKeys int) (vm *ValidatorManager, mockp2pManager *MockP2PManager, validatorMap *map[common.Address]*big.Int, validatorDetailsMap *map[common.Address]*ValidatorDetailsV2) {
	ct.HandlerLock.Lock()
	defer ct.HandlerLock.Unlock()
	ct.wgPacket.Wait()

	STARTUP_DELAY_MS = int64(2000)
	BLOCK_TIMEOUT_MS = int64(6000)
	ACK_BLOCK_TIMEOUT_MS = 18000 //relative to start of block locally
	BLOCK_CLEANUP_TIME_MS = int64(60000)
	MAX_ROUND = byte(2)
	BROADCAST_RESEND_DELAY = int64(100)
	BROADCAST_CLEANUP_DELAY = int64(1800000)
	CONSENSUS_DATA_REQUEST_RESEND_DELAY = int64(60000)
	SKIP_HASH_CHECK = true

	ct.waitMap = make(map[common.Address]bool)
	vm = NewValidatorManager(numKeys)

	valMap, _ := vm.GetValidatorsFn(common.Hash{})

	var valDetailsMap map[common.Address]*ValidatorDetailsV2
	valDetailsMap = make(map[common.Address]*ValidatorDetailsV2)

	for k, v := range valMap {
		valDetails := &ValidatorDetailsV2{
			Validator:     k,
			Balance:       v,
			NetBalance:    v,
			LastNiLBlock:  big.NewInt(0),
			NilBlockCount: big.NewInt(0),
		}
		valDetailsMap[k] = valDetails
	}
	validatorDetailsMap = &valDetailsMap

	mockp2pManager = &MockP2PManager{
		mockP2pHandlers:                 make(map[common.Address]*MockP2PHandler),
		blockPacketValidatorMap:         make(map[common.Address]bool),
		blockPacketsBetweenValidatorMap: make(map[common.Hash]bool),
		txnFinalize:                     make(map[common.Hash]bool),
	}

	for addr, _ := range valMap {
		consensusHandler := NewConsensusPacketHandler()
		consensusHandler.getValidatorsFn = vm.GetValidatorsFn
		consensusHandler.doesFinalizedTransactionExistFn = mockp2pManager.DoesFinalizedTransactionExistFn
		consensusHandler.getBlockConsensusContext = mockp2pManager.GetBlockConsensusContext
		consensusHandler.listValidatorsFn = vm.ListValidatorsAsMap
		account := accounts.Account{
			Address: addr,
		}
		consensusHandler.signFn = vm.SignDataSigAlg
		consensusHandler.signFnWithContext = vm.SignDataWithContext
		consensusHandler.account = account
		p2pHandler := &MockP2PHandler{
			mockP2pManager:   mockp2pManager,
			validator:        addr,
			consensusHandler: consensusHandler,
			validatorDetails: vm.valMap[addr],
			networkDetails:   MockNetworkDetails{},
			consensusTest:    ct,
		}
		consensusHandler.p2pHandler = p2pHandler
		p2pHandler.consensusHandler = consensusHandler
		mockp2pManager.mockP2pHandlers[addr] = p2pHandler
	}

	validatorMap = &valMap

	return
}

func (ct *ConsensusTest) WaitBlockCommit(parentHash common.Hash, mockp2pHandler *MockP2PHandler, t *testing.T) {
	ct.waitLock.Lock()

	valAddress := mockp2pHandler.validator
	_, ok := ct.waitMap[valAddress]
	if ok == true {
		t.Fatalf("validator wait already exists")
	}
	ct.waitLock.Unlock()

	for {
		txns := mockp2pHandler.GetValidatorTransactions()
		err := mockp2pHandler.consensusHandler.HandleConsensus(parentHash, txns, ct.TEST_CONSENSUS_BLOCK_NUMBER)
		if err != nil {
			//fmt.Println("HandleTransactions err", err)
		}
		time.Sleep(time.Millisecond * 1000)
	}
}

func VerifyBlockConsensusDataTest(parentHash common.Hash, p2p *MockP2PManager, validatorMap *map[common.Address]*big.Int, valDetailsMap *map[common.Address]*ValidatorDetailsV2, t *testing.T) {
	for _, handler := range p2p.mockP2pHandlers {
		blockState, _, err := handler.consensusHandler.getBlockState(parentHash)
		if err != nil {
			fmt.Println("VerifyBlockConsensusData getBlockState", err)
			t.Fatalf("failed")
		}
		if blockState != BLOCK_STATE_RECEIVED_COMMITS {
			continue
		}
		txns, err := handler.consensusHandler.getBlockSelectedTransactions(parentHash)
		if err != nil {
			t.Fatalf("failed")
		}

		blockConsensusData, blockAdditionalConsensusData, _, err := handler.consensusHandler.getBlockConsensusData(parentHash)
		if err != nil {
			fmt.Println("VerifyBlockConsensusData getBlockConsensusData", "err", err, "val", handler.validator)
			t.Fatalf("failed")
		} else {
			fmt.Println("VerifyBlockConsensusData getBlockConsensusData ok", handler.validator)
		}

		if blockConsensusData == nil || blockAdditionalConsensusData == nil {
			fmt.Println("VerifyBlockConsensusData nil")
			t.Fatalf("failed")
		}

		data, err := rlp.EncodeToBytes(blockAdditionalConsensusData)
		if err != nil {
			fmt.Println("EncodeToBytes", err)
			t.Fatalf("failed")
		}
		//fmt.Println("data len", len(data))
		blockAdditionalConsensusDataDecoded := BlockAdditionalConsensusData{}

		err = rlp.DecodeBytes(data, &blockAdditionalConsensusDataDecoded)
		if err != nil {
			t.Fatalf("failed")
		}
		//fmt.Println("len(blockAdditionalConsensusData.ConsensusPackets)",
		//	len(blockAdditionalConsensusData.ConsensusPackets), len(blockAdditionalConsensusDataDecoded.ConsensusPackets), blockAdditionalConsensusData.InitTime, blockAdditionalConsensusDataDecoded.InitTime)

		if len(blockAdditionalConsensusData.ConsensusPackets) != len(blockAdditionalConsensusDataDecoded.ConsensusPackets) {
			t.Fatalf("failed")
		}

		if blockAdditionalConsensusData.InitTime != blockAdditionalConsensusDataDecoded.InitTime {
			t.Fatalf("failed")
		}

		data2, err := rlp.EncodeToBytes(blockAdditionalConsensusDataDecoded)
		if err != nil {
			t.Fatalf("failed")
		}

		if bytes.Compare(data, data2) != 0 {
			t.Fatalf("failed")
		}

		//Consensus Context
		blockContext, err := getBlockConsensusContext("", parentHash)
		if err != nil {
			t.Fatalf("failed")
		}
		consensusContext := crypto.Keccak256Hash(blockContext[:], []byte(strconv.Itoa(len(*validatorMap))))

		var valDetails map[common.Address]*ValidatorDetailsV2
		if valDetailsMap != nil {
			valDetails = *valDetailsMap
		}
		preparedInner, err := PrepareConsensusState(parentHash, consensusContext, *validatorMap, valDetails, CurrentConsensusTest.TEST_CONSENSUS_BLOCK_NUMBER)
		if err != nil {
			t.Fatalf("PrepareConsensusState failed: %v", err)
		}
		_, err = VerifyBlockConsensusDataInner(txns, parentHash, blockConsensusData, blockAdditionalConsensusData, preparedInner, CurrentConsensusTest.TEST_CONSENSUS_BLOCK_NUMBER, consensusContext)
		if err != nil {
			t.Fatalf("VerifyBlockConsensusDataInner failed")
		}
	}
}

func ValidateTest(validatorMap *map[common.Address]*big.Int, valDetailsMap *map[common.Address]*ValidatorDetailsV2, startTime int64, parentHash common.Hash, p2p *MockP2PManager, minPass int, maxWaitCount int,
	expectedVoteMap map[VoteType]bool, expectedState BlockRoundState, t *testing.T) bool {
	i := 0
	j := 0
	count := 0
	for {
		for _, handler := range p2p.mockP2pHandlers {
			blockState, _, err := handler.consensusHandler.getBlockState(parentHash)
			if err != nil {
				return false
			}
			blockVote, err := handler.consensusHandler.getBlockVote(parentHash)
			if err != nil {
				return false
			}
			if blockState == expectedState {
				if expectedVoteMap[blockVote] {
					i = i + 1
				} else {
					j = j + 1
				}
			}
		}
		if i >= minPass {
			PrintState(parentHash, p2p.mockP2pHandlers, startTime)
			VerifyBlockConsensusDataTest(parentHash, p2p, validatorMap, valDetailsMap, t)
			return true
		}
		if j >= minPass {
			PrintState(parentHash, p2p.mockP2pHandlers, startTime)
			VerifyBlockConsensusDataTest(parentHash, p2p, validatorMap, valDetailsMap, t)
			log.Error("minpass failure", "j", j, "minPass", minPass)
			return false
		}
		if count == maxWaitCount {
			PrintState(parentHash, p2p.mockP2pHandlers, startTime)
			VerifyBlockConsensusDataTest(parentHash, p2p, validatorMap, valDetailsMap, t)
			log.Error("maxWaitCount failure", "count", count, "maxWaitCount", maxWaitCount)
			return false
		} else {
			PrintState(parentHash, p2p.mockP2pHandlers, startTime)
			time.Sleep(time.Second * 1)
			i = 0
			count = count + 1
		}
	}
}

func getTestParentHash(blockNumber uint64) common.Hash {
	return common.BytesToHash([]byte(strconv.FormatUint(blockNumber, 10)))
}

func testPacketHandler_basic(numKeys int, blockNumber uint64, t *testing.T) {
	_, p2p, valMap, valDetailsMap := NewConsensusTest(numKeys, blockNumber, t.Name())

	parentHash := getTestParentHash(blockNumber)

	startTime := time.Now().UnixNano() / int64(time.Millisecond)
	for _, handler := range p2p.mockP2pHandlers {
		h := handler
		go CurrentConsensusTest.WaitBlockCommit(parentHash, h, t)
	}

	if ValidateTest(valMap, valDetailsMap, startTime, parentHash, p2p, numKeys, CurrentConsensusTest.MaxWaitCount, map[VoteType]bool{VOTE_TYPE_OK: true}, BLOCK_STATE_RECEIVED_COMMITS, t) == false {
		t.Fatalf("failed")
	}

	for _, handler := range p2p.mockP2pHandlers {
		h := handler
		txnList, err := h.consensusHandler.getBlockSelectedTransactions(parentHash)
		if err != nil || txnList == nil || len(txnList) != 0 {
			t.Fatalf("failed")
		}
	}
}

func TestPacketHandler_SigAlgSwitch_block(t *testing.T) {
	fmt.Println("TestPacketHandler_SigAlgSwitch_block starting")
	var blockNumbers = []uint64{defaults.DefaultConfig.PosConfig.SigAlgSwitchBlock}

	for _, b := range blockNumbers {
		fmt.Println("TEST_CONSENSUS_BLOCK_NUMBER", b)
		for i := 1; i <= TEST_ITERATIONS; i++ {
			fmt.Println("iteration", i)
			testPacketHandler_basic(4, b, t)
		}
	}
	fmt.Println("TestPacketHandler_SigAlgSwitch_block done")
}

func TestPacketHandler_SigAlgSwitch_block_full_sign(t *testing.T) {
	fmt.Println("TestPacketHandler_SigAlgSwitch_block_full_sign starting")
	var blockNumbers = []uint64{3604480} //full sign block after SigAlgSwitchBlock

	for _, b := range blockNumbers {
		fmt.Println("TEST_CONSENSUS_BLOCK_NUMBER", b)
		for i := 1; i <= TEST_ITERATIONS; i++ {
			fmt.Println("iteration", i)
			testPacketHandler_basic(4, b, t)
		}
	}
	fmt.Println("TestPacketHandler_SigAlgSwitch_block_full_sign done")
}

func TestPacketHandler_basic_various_blocks_post_offline_validator_block(t *testing.T) {
	fmt.Println("TestPacketHandler_basic_various_blocks starting")
	var blockNumbers = []uint64{defaults.DefaultConfig.PosConfig.SigAlgSwitchBlock, defaults.DefaultConfig.DeepCheckStartBlock, defaults.DefaultConfig.PosConfig.OfflineValidatorV4StartBlock}

	for _, b := range blockNumbers {
		fmt.Println("TEST_CONSENSUS_BLOCK_NUMBER", b)
		for i := 1; i <= TEST_ITERATIONS; i++ {
			fmt.Println("iteration", i)
			testPacketHandler_basic(4, b, t)
		}
	}
	fmt.Println("TestPacketHandler_basic_various_blocks done")
}

func TestPacketHandler_offline_validator_block(t *testing.T) {
	fmt.Println("TestPacketHandler_basic_various_blocks starting")
	var blockNumbers = []uint64{defaults.DefaultConfig.PosConfig.OfflineValidatorV4StartBlock}

	for _, b := range blockNumbers {
		fmt.Println("TEST_CONSENSUS_BLOCK_NUMBER", b)
		for i := 1; i <= TEST_ITERATIONS; i++ {
			fmt.Println("iteration", i)
			testPacketHandler_basic(4, b, t)
		}
	}
	fmt.Println("TestPacketHandler_basic_various_blocks done")
}

func TestPacketHandler_basic_various_blocks(t *testing.T) {
	// Sorted ascending by their mainnet block values; covers every block-denominated field in defaults/config.go.
	testCases := []struct {
		name        string
		blockNumber uint64
	}{
		{"BlockOne", 1},
		{"MinOfflineProposerBlockDelay", defaults.DefaultConfig.PosConfig.MinOfflineProposerBlockDelay},
		{"FULL_SIGN_PROPOSAL_FREQUENCY_BLOCKS", defaults.DefaultConfig.PosConfig.FULL_SIGN_PROPOSAL_FREQUENCY_BLOCKS},
		{"CONTEXT_BASED_BLOCK_THRESHOLD", defaults.DefaultConfig.PosConfig.CONTEXT_BASED_BLOCK_THRESHOLD},
		{"RewardStartBlockNumber", defaults.DefaultConfig.PosConfig.RewardStartBlockNumber},
		{"FULL_SIGN_PROPOSAL_CUTOFF_BLOCK", defaults.DefaultConfig.PosConfig.FULL_SIGN_PROPOSAL_CUTOFF_BLOCK},
		{"STAKING_CONTRACT_V2_CUTOFF_BLOCK", defaults.DefaultConfig.PosConfig.STAKING_CONTRACT_V2_CUTOFF_BLOCK},
		{"CONSENSUS_CONTEXT_START_BLOCK", defaults.DefaultConfig.PosConfig.CONSENSUS_CONTEXT_START_BLOCK},
		{"VALIDATOR_NIL_BLOCK_START_BLOCK", defaults.DefaultConfig.PosConfig.VALIDATOR_NIL_BLOCK_START_BLOCK},
		{"BLOCK_PROPOSER_NIL_BLOCK_START_BLOCK", defaults.DefaultConfig.PosConfig.BLOCK_PROPOSER_NIL_BLOCK_START_BLOCK},
		{"CONSENSUS_CONTEXT_MAX_BLOCK_COUNT", defaults.DefaultConfig.PosConfig.CONSENSUS_CONTEXT_MAX_BLOCK_COUNT},
		{"CONTEXT_BASED_START_BLOCK", defaults.DefaultConfig.PosConfig.CONTEXT_BASED_START_BLOCK},
		{"BLOCK_TIME_ORIG_START_BLOCK", defaults.DefaultConfig.PosConfig.BLOCK_TIME_ORIG_START_BLOCK},
		{"PACKET_PROTOCOL_START_BLOCK", defaults.DefaultConfig.PosConfig.PACKET_PROTOCOL_START_BLOCK},
		{"SixtyVoteStartBlock", defaults.DefaultConfig.PosConfig.SixtyVoteStartBlock},
		{"SlashStartBlockNumber", defaults.DefaultConfig.PosConfig.SlashStartBlockNumber},
		{"PROPOSAL_TIME_HASH_START_BLOCK", defaults.DefaultConfig.PosConfig.PROPOSAL_TIME_HASH_START_BLOCK},
		{"BLOCK_PROPOSER_OFFLINE_V2_START_BLOCK", defaults.DefaultConfig.PosConfig.BLOCK_PROPOSER_OFFLINE_V2_START_BLOCK},
		{"SlashV2StartBlock", defaults.DefaultConfig.PosConfig.SlashV2StartBlock},
		{"OfflineValidatorDeferStartBlock", defaults.DefaultConfig.PosConfig.OfflineValidatorDeferStartBlock},
		{"SixtySevenVoteStartBlock", defaults.DefaultConfig.PosConfig.SixtySevenVoteStartBlock},
		{"OfflineValidatorV4StartBlock", defaults.DefaultConfig.PosConfig.OfflineValidatorV4StartBlock},
		{"SigAlgSwitchBlock", defaults.DefaultConfig.PosConfig.SigAlgSwitchBlock},
		{"DeepCheckStartBlock", defaults.DefaultConfig.DeepCheckStartBlock},
		{"GasPriceStartBlock", defaults.DefaultConfig.GasPriceStartBlock},
		{"ConversionTxnLastBlockNumber", defaults.DefaultConfig.ConversionTxnLastBlockNumber},
		{"DynamicFeeTxStartBlock", defaults.DefaultConfig.PosConfig.DynamicFeeTxStartBlock},
		{"SkipProposerStartBlock", defaults.DefaultConfig.PosConfig.SkipProposerStartBlock},
		{"SkipProposerEndBlock", defaults.DefaultConfig.PosConfig.SkipProposerEndBlock},
		{"ExtraDataV3StartBlock", defaults.DefaultConfig.PosConfig.ExtraDataV3StartBlock},
		{"Normalizationv2StartBlock", defaults.DefaultConfig.PosConfig.Normalizationv2StartBlock},
		{"ValidatorCountV2StartBlock", defaults.DefaultConfig.PosConfig.ValidatorCountV2StartBlock},
		{"GasV2StartBlock", defaults.DefaultConfig.PosConfig.GasV2StartBlock},
		{"GasTipStartBlock", defaults.DefaultConfig.PosConfig.GasTipStartBlock},
		{"SystemContractV3StartBlock", defaults.DefaultConfig.PosConfig.SystemContractV3StartBlock},
		{"GranularBlockTimeStartBlock", defaults.DefaultConfig.PosConfig.GranularBlockTimeStartBlock},
		{"UpstreamConsensusFixesV1StartBlock", defaults.DefaultConfig.PosConfig.UpstreamConsensusFixesV1StartBlock},
		{"BlockTimeBindingV1StartBlock", defaults.DefaultConfig.PosConfig.BlockTimeBindingV1StartBlock},
		{"GasV3StartBlock", defaults.DefaultConfig.PosConfig.GasV3StartBlock},
		// GasV3StartBlock is the last scheduled cutoff; also cover the first block after it.
		{"GasV3StartBlockPlusOne", defaults.DefaultConfig.PosConfig.GasV3StartBlock + 1},
		{"ConsensusMalleabilityV1StartBlock", defaults.DefaultConfig.PosConfig.ConsensusMalleabilityV1StartBlock},
	}

	for _, tc := range testCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			fmt.Println("TEST_CONSENSUS_BLOCK_NUMBER", tc.blockNumber)
			for i := 1; i <= TEST_ITERATIONS; i++ {
				fmt.Println("iteration", i)
				testPacketHandler_basic(4, tc.blockNumber, t)
			}
		})
	}

	// Breakglass modes, run last so every case above runs with the flags unset. Each uses
	// its own block number so stray packets cannot cross between subtests.
	breakglassCases := []struct {
		name        string
		blockNumber uint64
		setup       func(t *testing.T, blockNumber uint64)
	}{
		{"ValidatorBreakglassBlock", defaults.DefaultConfig.PosConfig.GasV3StartBlock + 2, setupValidatorBreakglassForTest},
		{"CryptoBreakglassBlock", defaults.DefaultConfig.PosConfig.GasV3StartBlock + 3, setupCryptoBreakglassForTest},
	}

	for _, tc := range breakglassCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			tc.setup(t, tc.blockNumber)
			fmt.Println("TEST_CONSENSUS_BLOCK_NUMBER", tc.blockNumber)
			for i := 1; i <= TEST_ITERATIONS; i++ {
				fmt.Println("iteration", i)
				testPacketHandler_basic(4, tc.blockNumber, t)
			}
		})
	}
}

func TestPacketHandler_basic(t *testing.T) {
	for i := 1; i <= TEST_ITERATIONS; i++ {
		fmt.Println("iteration", i)
		testPacketHandler_basic(4, uint64(1), t)
	}
}

func TestPacketHandler_basic_max_validators(t *testing.T) {
	for i := 1; i <= 1; i++ {
		fmt.Println("iteration", i)
		testPacketHandler_basic(8, uint64(1), t)
	}
}

func testPacketHandler_min_basic(t *testing.T) {
	numKeys := 4
	_, p2p, valMap, valDetailsMap := NewConsensusTest(numKeys, 1, t.Name())

	parentHash := getTestParentHash(CurrentConsensusTest.TEST_CONSENSUS_BLOCK_NUMBER)

	startTime := time.Now().UnixNano() / int64(time.Millisecond)
	proposer, _, _ := getBlockProposer(parentHash, valMap, 1, valDetailsMap, CurrentConsensusTest.TEST_CONSENSUS_BLOCK_NUMBER, common.ZERO_HASH)

	skipped := false
	c := 0
	skipList := make(map[common.Address]bool)
	for _, handler := range p2p.mockP2pHandlers {
		h := handler
		if h.validator.IsEqualTo(proposer) == false && skipped == false {
			skipped = true
			skipList[h.validator] = true
			continue
		}
		go CurrentConsensusTest.WaitBlockCommit(parentHash, h, t)
		c = c + 1
	}

	fmt.Println("c", c)

	if ValidateTest(valMap, valDetailsMap, startTime, parentHash, p2p, 3, CurrentConsensusTest.MaxWaitCount, map[VoteType]bool{VOTE_TYPE_OK: true}, BLOCK_STATE_RECEIVED_COMMITS, t) == false {
		t.Fatalf("failed")
	}

	for _, handler := range p2p.mockP2pHandlers {
		h := handler
		txnList, err := h.consensusHandler.getBlockSelectedTransactions(parentHash)
		if skipList[h.validator] {
			if err == nil {
				t.Fatalf("failed")
			}
		} else {
			if err != nil || txnList == nil || len(txnList) != 0 {
				t.Fatalf("failed")
			}
		}
	}
}

func TestPacketHandler_min_basic(t *testing.T) {
	for i := 1; i <= TEST_ITERATIONS; i++ {
		fmt.Println("iteration", i)
		testPacketHandler_min_basic(t)
	}
}

func testPacketHandler_extended_failure(t *testing.T, numKeys int, minPass int, responsiveValidators int) {
	_, p2p, valMap, valDetailsMap := NewConsensusTest(numKeys, 1, t.Name())

	parentHash := getTestParentHash(CurrentConsensusTest.TEST_CONSENSUS_BLOCK_NUMBER)

	startTime := time.Now().UnixNano() / int64(time.Millisecond)
	proposer, _, _ := getBlockProposer(parentHash, valMap, 1, valDetailsMap, CurrentConsensusTest.TEST_CONSENSUS_BLOCK_NUMBER, common.ZERO_HASH)

	for _, handler := range p2p.mockP2pHandlers {
		h := handler
		if h.validator.IsEqualTo(proposer) == true {
			go CurrentConsensusTest.WaitBlockCommit(parentHash, h, t)
			break
		}
	}

	skipList := make(map[common.Address]bool)
	c := 1
	for _, handler := range p2p.mockP2pHandlers {
		h := handler
		if h.validator.IsEqualTo(proposer) == true {
			continue
		}
		if c >= responsiveValidators {
			skipList[h.validator] = true
			c = c + 1
			continue
		}
		go CurrentConsensusTest.WaitBlockCommit(parentHash, h, t)
		c = c + 1
	}

	fmt.Println("c", c)

	if ValidateTest(valMap, valDetailsMap, startTime, parentHash, p2p, minPass, CurrentConsensusTest.MaxWaitCount, map[VoteType]bool{VOTE_TYPE_OK: true}, BLOCK_STATE_RECEIVED_COMMITS, t) == false {
		t.Fatalf("failed")
	}

	for _, handler := range p2p.mockP2pHandlers {
		h := handler
		txnList, err := h.consensusHandler.getBlockSelectedTransactions(parentHash)
		if skipList[h.validator] {
			if err == nil {
				t.Fatalf("failed")
			}
		} else {
			if err != nil || txnList == nil || len(txnList) != 0 {
				t.Fatalf("failed")
			}
		}
	}
}

func TestPacketHandler_extended_failure(t *testing.T) {
	for i := 1; i <= TEST_ITERATIONS; i++ {
		fmt.Println("iteration", i)
		testPacketHandler_extended_failure(t, 4, 3, 3)
		//testPacketHandler_extended_failure(t, 32, 23, 23)
	}
}

func testPacketHandler_min_negative(t *testing.T, numKeys int, minPass int, unresponsiveValCount int) {
	_, p2p, valMap, valDetailsMap := NewConsensusTest(numKeys, 1, t.Name())

	parentHash := getTestParentHash(CurrentConsensusTest.TEST_CONSENSUS_BLOCK_NUMBER)
	c := 1
	startTime := time.Now().UnixNano() / int64(time.Millisecond)
	proposer, _, _ := getBlockProposer(parentHash, valMap, 1, valDetailsMap, CurrentConsensusTest.TEST_CONSENSUS_BLOCK_NUMBER, common.ZERO_HASH)
	skipList := make(map[common.Address]bool)

	for _, handler := range p2p.mockP2pHandlers {
		h := handler
		if h.validator.IsEqualTo(proposer) == false && len(skipList) < unresponsiveValCount {
			skipList[h.validator] = true
			continue
		}
		go CurrentConsensusTest.WaitBlockCommit(parentHash, h, t)
		c = c + 1
	}

	if ValidateTest(valMap, valDetailsMap, startTime, parentHash, p2p, minPass, CurrentConsensusTest.MaxWaitCount, map[VoteType]bool{VOTE_TYPE_OK: true}, BLOCK_STATE_RECEIVED_COMMITS, t) == true {
		t.Fatalf("failed")
	}

	for _, handler := range p2p.mockP2pHandlers {
		h := handler
		_, err := h.consensusHandler.getBlockSelectedTransactions(parentHash)
		if err == nil {
			t.Fatalf("failed")
		}
	}
}

func TestPacketHandler_min_negative(t *testing.T) {
	for i := 1; i <= TEST_ITERATIONS; i++ {
		fmt.Println("iteration", i)
		testPacketHandler_min_negative(t, 4, 3, 2)
	}
}

func testPacketHandler_no_round2_then_round2(t *testing.T, numKeys int, minPass int) {
	_, p2p, valMap, valDetailsMap := NewConsensusTest(numKeys, 1, t.Name())

	parentHash := getTestParentHash(CurrentConsensusTest.TEST_CONSENSUS_BLOCK_NUMBER)
	c := 1
	startTime := time.Now().UnixNano() / int64(time.Millisecond)
	proposer, _, _ := getBlockProposer(parentHash, valMap, 1, valDetailsMap, CurrentConsensusTest.TEST_CONSENSUS_BLOCK_NUMBER, common.ZERO_HASH)
	skipCount := 0
	unresponsiveValCount := 2
	var valSkipList []common.Address
	valSkipList = make([]common.Address, 0)

	for _, handler := range p2p.mockP2pHandlers {
		h := handler
		if h.validator.IsEqualTo(proposer) == false && skipCount < unresponsiveValCount {
			_, round, err := h.consensusHandler.getBlockState(parentHash)
			if err != nil || round <= 1 {
				skipCount = skipCount + 1
				valSkipList = append(valSkipList, h.validator)
				continue
			}
		}

		numTxns := 1
		txns := make([]common.Hash, numTxns)
		for i := 0; i < numTxns; i++ {
			txns[i] = common.BytesToHash([]byte{byte(rand.Intn(255))})
			h.SetValidatorTransactions(txns)
		}
		h.SetValidatorTransactions(txns)

		go CurrentConsensusTest.WaitBlockCommit(parentHash, h, t)
		c = c + 1
	}

	breakLoop := false
	checkTime := time.Now()

	fmt.Println("Stage 2")
	for {
		commitCount := 0
		for _, handler := range p2p.mockP2pHandlers {
			h := handler
			state, round, _ := h.consensusHandler.getBlockState(parentHash)
			if round > byte(1) {
				t.Fatalf("failed")
			}
			if state == BLOCK_STATE_RECEIVED_COMMITS {
				commitCount = commitCount + 1
				if commitCount >= minPass {
					breakLoop = true
					break
				}
			}
			if HasExceededTimeThreshold(checkTime, int64(BLOCK_TIMEOUT_MS*2)) {
				for _, v := range valSkipList {
					vh := p2p.mockP2pHandlers[v]

					numTxns := 1
					txns := make([]common.Hash, numTxns)
					for i := 0; i < numTxns; i++ {
						txns[i] = common.BytesToHash([]byte{byte(rand.Intn(255))})
					}
					vh.SetValidatorTransactions(txns)
					go CurrentConsensusTest.WaitBlockCommit(parentHash, vh, t)
				}
				breakLoop = true
				break
			}
		}
		if breakLoop {
			break
		}
		PrintState(parentHash, p2p.mockP2pHandlers, startTime)
		time.Sleep(time.Second * 1)
	}

	fmt.Println("ValidateTest start")
	if ValidateTest(valMap, valDetailsMap, startTime, parentHash, p2p, 3, CurrentConsensusTest.MaxWaitCount*2, map[VoteType]bool{VOTE_TYPE_NIL: true, VOTE_TYPE_OK: true}, BLOCK_STATE_RECEIVED_COMMITS, t) == false {
		t.Fatalf("failed")
	}

	hasRound2 := false
	commitCount := 0
	for _, handler := range p2p.mockP2pHandlers {
		h := handler
		blockRoundState, round, _ := h.consensusHandler.getBlockState(parentHash)
		if round > byte(1) {
			hasRound2 = true
		}
		if blockRoundState == BLOCK_STATE_RECEIVED_COMMITS {
			commitCount = commitCount + 1
		}
	}
	fmt.Println("commitCount", commitCount)
	if commitCount >= 3 {
		return
	}
	if hasRound2 == false {
		t.Fatalf("failed")
	}
}

func TestPacketHandler_no_round2_then_round2(t *testing.T) {
	for i := 1; i <= TEST_ITERATIONS; i++ {
		fmt.Println("iteration", i)
		testPacketHandler_no_round2_then_round2(t, 4, 3)
	}
}

func testPacketHandler_bifurcated(t *testing.T) {
	_, p2p, valMap, valDetailsMap := NewConsensusTest(4, 1, t.Name())
	parentHash := getTestParentHash(CurrentConsensusTest.TEST_CONSENSUS_BLOCK_NUMBER)
	proposer, _, _ := getBlockProposer(parentHash, valMap, 1, valDetailsMap, CurrentConsensusTest.TEST_CONSENSUS_BLOCK_NUMBER, common.ZERO_HASH)
	c := 0
	startTime := time.Now().UnixNano() / int64(time.Millisecond)

	valList := make([]common.Address, 4)
	j := 0
	var p2pManager *MockP2PManager
	proposerIndex := 0
	for _, handler := range p2p.mockP2pHandlers {
		valList[j].CopyFrom(handler.validator)
		if handler.validator.IsEqualTo(proposer) {
			proposerIndex = j
		}
		j = j + 1
		p2pManager = handler.mockP2pManager
	}
	if proposerIndex != 0 {
		var tmp common.Address
		tmp.CopyFrom(valList[0])
		valList[0].CopyFrom(proposer)
		valList[proposerIndex].CopyFrom(tmp)
	}
	p2pManager.BlockPacketsBetweenValidators(valList[0], valList[2])
	p2pManager.BlockPacketsBetweenValidators(valList[0], valList[3])

	var prev *MockP2PHandler
	for _, handler := range p2p.mockP2pHandlers {
		h := handler
		if c%2 == 1 {
			h.mockP2pManager.BlockPacketsBetweenValidators(h.validator, prev.validator)
		}

		numTxns := 1
		txns := make([]common.Hash, numTxns)
		for i := 0; i < numTxns; i++ {
			txns[i] = common.BytesToHash([]byte{byte(rand.Intn(255))})
		}
		h.SetValidatorTransactions(txns)
		prev = h
		go CurrentConsensusTest.WaitBlockCommit(parentHash, h, t)
		c = c + 1
	}

	loopCount := 0
	for {
		commitCount := 0
		for _, handler := range p2p.mockP2pHandlers {
			h := handler
			state, _, _ := h.consensusHandler.getBlockState(parentHash)
			if state == BLOCK_STATE_RECEIVED_COMMITS {
				if loopCount <= 60 {
					t.Fatalf("failed")
				} else {
					commitCount = commitCount + 1
				}
			}
		}
		PrintState(parentHash, p2p.mockP2pHandlers, startTime)
		if commitCount >= 3 {
			return
		}
		loopCount = loopCount + 1
		if loopCount == 60 {
			p2pManager.DeleteAllPacketBlocks()
		} else if loopCount >= 120 {
			t.Fatalf("failed")
		}
		fmt.Println("loopCount", loopCount)
		time.Sleep(time.Second * 1)
	}
}

func TestPacketHandler_bifurcated(t *testing.T) {
	for i := 1; i <= TEST_ITERATIONS; i++ {
		fmt.Println("iteration", i)
		testPacketHandler_bifurcated(t)
	}
}

func testPacketHandler_round2(t *testing.T, numKeys int, minPass int) {
	_, p2p, valMap, valDetailsMap := NewConsensusTest(numKeys, 1, t.Name())
	parentHash := getTestParentHash(CurrentConsensusTest.TEST_CONSENSUS_BLOCK_NUMBER)
	c := 0
	startTime := time.Now().UnixNano() / int64(time.Millisecond)

	var prev *MockP2PHandler
	for _, handler := range p2p.mockP2pHandlers {
		h := handler
		if c%2 == 1 {
			h.mockP2pManager.BlockPacketsBetweenValidators(h.validator, prev.validator)
		}

		numTxns := 1
		txns := make([]common.Hash, numTxns)
		for i := 0; i < numTxns; i++ {
			txns[i] = common.BytesToHash([]byte{byte(rand.Intn(255))})
		}
		h.SetValidatorTransactions(txns)
		prev = h
		go CurrentConsensusTest.WaitBlockCommit(parentHash, h, t)
		c = c + 1
	}

	breakLoop := false
	loopCount := 0
	for {
		for _, handler := range p2p.mockP2pHandlers {
			h := handler
			_, round, _ := h.consensusHandler.getBlockState(parentHash)
			if round == 2 {
				h.mockP2pManager.DeleteAllPacketBlocks()
				breakLoop = true
				break
			}
		}
		if breakLoop {
			break
		}
		PrintState(parentHash, p2p.mockP2pHandlers, startTime)
		loopCount = loopCount + 1
		if loopCount >= 60 {
			t.Fatalf("failed")
		}
		time.Sleep(time.Second * 1)
	}

	fmt.Println("===============Round 2 start")
	if ValidateTest(valMap, valDetailsMap, startTime, parentHash, p2p, minPass, CurrentConsensusTest.MaxWaitCount*2, map[VoteType]bool{VOTE_TYPE_OK: true, VOTE_TYPE_NIL: true}, BLOCK_STATE_RECEIVED_COMMITS, t) == false {
		t.Fatalf("failed")
	}

	txnCountOk := 0
	var combinedTxnListHash common.Hash
	for _, handler := range p2p.mockP2pHandlers {
		h := handler
		txnList, err := h.consensusHandler.getBlockSelectedTransactions(parentHash)
		if err == nil {
			txnCountOk = txnCountOk + 1
			vote, err := h.consensusHandler.getBlockVote(parentHash)
			if err != nil {
				t.Fatalf("failed")
			}
			if vote == VOTE_TYPE_OK {
				//if txnList == nil || len(txnList) < 1 {
				//	t.Fatalf("failed")
				//}

				_, round, _ := h.consensusHandler.getBlockState(parentHash)
				if err != nil {
					t.Fatalf("failed")
				}

				txnHash := GetCombinedTxnHash(parentHash, round, txnList)
				if combinedTxnListHash.IsEqualTo(ZERO_HASH) {
					combinedTxnListHash.CopyFrom(txnHash)
				} else {
					if combinedTxnListHash.IsEqualTo(txnHash) != true {
						t.Fatalf("failed")
					}
				}
			} else {
				if txnList != nil || len(txnList) > 0 {
					t.Fatalf("failed")
				}
			}
		}
	}
	if txnCountOk < minPass {
		t.Fatalf("failed")
	}
}

func TestPacketHandler_round2(t *testing.T) {
	for i := 1; i <= TEST_ITERATIONS; i++ {
		fmt.Println("iteration", i)
		testPacketHandler_round2(t, 4, 3)
	}
}

func testPacketHandler_basic_txns(t *testing.T) {
	numKeys := 4
	_, p2p, valMap, valDetailsMap := NewConsensusTest(numKeys, 1, t.Name())

	startTime := time.Now().UnixNano() / int64(time.Millisecond)
	parentHash := getTestParentHash(CurrentConsensusTest.TEST_CONSENSUS_BLOCK_NUMBER)
	numTxns := 5
	txns := make([]common.Hash, numTxns)
	for i := 0; i < numTxns; i++ {
		txns[i] = common.BytesToHash([]byte{byte(i)})
	}

	for _, handler := range p2p.mockP2pHandlers {
		h := handler
		h.SetValidatorTransactions(txns)
		go CurrentConsensusTest.WaitBlockCommit(parentHash, h, t)
	}

	if ValidateTest(valMap, valDetailsMap, startTime, parentHash, p2p, numKeys, CurrentConsensusTest.MaxWaitCount, map[VoteType]bool{VOTE_TYPE_OK: true}, BLOCK_STATE_RECEIVED_COMMITS, t) == false {
		t.Fatalf("failed")
	}

	txnCountOk := 0
	var combinedTxnListHash common.Hash
	for _, handler := range p2p.mockP2pHandlers {
		h := handler
		txnList, err := h.consensusHandler.getBlockSelectedTransactions(parentHash)
		if err == nil {
			txnCountOk = txnCountOk + 1
			if txnList == nil || len(txnList) < 5 {
				t.Fatalf("failed")
			}

			_, round, _ := h.consensusHandler.getBlockState(parentHash)
			if err != nil {
				t.Fatalf("failed")
			}

			txnHash := GetCombinedTxnHash(parentHash, round, txnList)
			if combinedTxnListHash.IsEqualTo(ZERO_HASH) {
				combinedTxnListHash.CopyFrom(txnHash)
			} else {
				if combinedTxnListHash.IsEqualTo(txnHash) != true {
					t.Fatalf("failed")
				}
			}
		}
	}
	if txnCountOk < numKeys {
		t.Fatalf("failed")
	}
}

func TestPacketHandler_basic_txns(t *testing.T) {
	for i := 1; i <= TEST_ITERATIONS; i++ {
		fmt.Println("iteration", i)
		testPacketHandler_basic_txns(t)
	}
}

func testPacketHandler_basic_txns_finalize_fail(t *testing.T) {
	numKeys := 4
	_, p2p, valMap, valDetailsMap := NewConsensusTest(numKeys, 1, t.Name())

	startTime := time.Now().UnixNano() / int64(time.Millisecond)
	parentHash := getTestParentHash(CurrentConsensusTest.TEST_CONSENSUS_BLOCK_NUMBER)
	numTxns := 5
	txns := make([]common.Hash, numTxns)
	for i := 0; i < numTxns; i++ {
		txns[i] = common.BytesToHash([]byte{byte(i)})
		if i > 3 {
			p2p.SetTransactionFinalizeState(txns[i], true)
		}
	}

	for _, handler := range p2p.mockP2pHandlers {
		h := handler
		h.SetValidatorTransactions(txns)
		go CurrentConsensusTest.WaitBlockCommit(parentHash, h, t)
	}

	if ValidateTest(valMap, valDetailsMap, startTime, parentHash, p2p, numKeys-1, CurrentConsensusTest.MaxWaitCount*2, map[VoteType]bool{VOTE_TYPE_NIL: true}, BLOCK_STATE_RECEIVED_COMMITS, t) == false {
		t.Fatalf("failed")
	}
}

func TestPacketHandler_basic_txns_finalize_fail(t *testing.T) {
	for i := 1; i <= TEST_ITERATIONS; i++ {
		fmt.Println("iteration", i)
		testPacketHandler_basic_txns_finalize_fail(t)
	}
}

func testPacketHandler_split_txns(t *testing.T) {
	numKeys := 6
	_, p2p, valMap, valDetailsMap := NewConsensusTest(numKeys, 1, t.Name())
	rand.Seed(time.Now().UnixNano())

	parentHash := getTestParentHash(CurrentConsensusTest.TEST_CONSENSUS_BLOCK_NUMBER)

	j := 0
	startTime := time.Now().UnixNano() / int64(time.Millisecond)
	for _, handler := range p2p.mockP2pHandlers {
		numTxns := 1
		txns := make([]common.Hash, numTxns)
		for i := 0; i < numTxns; i++ {
			txns[i] = common.BytesToHash([]byte{byte(rand.Intn(255))})
			j = j + 1
		}
		handler.SetValidatorTransactions(txns)
	}

	for _, handler := range p2p.mockP2pHandlers {
		h := handler
		go CurrentConsensusTest.WaitBlockCommit(parentHash, h, t)

	}

	if ValidateTest(valMap, valDetailsMap, startTime, parentHash, p2p, numKeys, CurrentConsensusTest.MaxWaitCount, map[VoteType]bool{VOTE_TYPE_OK: true}, BLOCK_STATE_RECEIVED_COMMITS, t) == false {
		t.Fatalf("failed")
	}

	txnCountOk := 0
	var combinedTxnListHash common.Hash
	for _, handler := range p2p.mockP2pHandlers {
		h := handler
		txnList, err := h.consensusHandler.getBlockSelectedTransactions(parentHash)
		if err == nil {
			txnCountOk = txnCountOk + 1
			if txnList == nil || len(txnList) < 1 {
				t.Fatalf("failed")
			}

			_, round, _ := h.consensusHandler.getBlockState(parentHash)
			if err != nil {
				t.Fatalf("failed")
			}

			txnHash := GetCombinedTxnHash(parentHash, round, txnList)
			if combinedTxnListHash.IsEqualTo(ZERO_HASH) {
				combinedTxnListHash.CopyFrom(txnHash)
			} else {
				if combinedTxnListHash.IsEqualTo(txnHash) != true {
					t.Fatalf("failed")
				}
			}
		}
	}
	if txnCountOk < numKeys {
		t.Fatalf("failed")
	}
}

func TestPacketHandler_split_txns(t *testing.T) {
	for i := 1; i <= TEST_ITERATIONS; i++ {
		fmt.Println("iteration", i)
		testPacketHandler_split_txns(t)
	}
}

func testPacketHandler_split_increasing_txns(t *testing.T) {
	numKeys := 8
	_, p2p, valMap, valDetailsMap := NewConsensusTest(numKeys, 1, t.Name())

	parentHash := getTestParentHash(CurrentConsensusTest.TEST_CONSENSUS_BLOCK_NUMBER)

	j := 0
	numTxns := 0
	startTime := time.Now().UnixNano() / int64(time.Millisecond)
	for _, handler := range p2p.mockP2pHandlers {
		numTxns = numTxns + 1
		txns := make([]common.Hash, numTxns)
		for i := 0; i < numTxns; i++ {
			txns[i] = common.BytesToHash([]byte{byte(j)})
			j = j + 1
		}
		h := handler
		handler.SetValidatorTransactions(txns)
		go CurrentConsensusTest.WaitBlockCommit(parentHash, h, t)
	}

	if ValidateTest(valMap, valDetailsMap, startTime, parentHash, p2p, 7, CurrentConsensusTest.MaxWaitCount, map[VoteType]bool{VOTE_TYPE_OK: true}, BLOCK_STATE_RECEIVED_COMMITS, t) == false {
		t.Fatalf("failed")
	}

	txnCountOk := 0
	var combinedTxnListHash common.Hash
	for _, handler := range p2p.mockP2pHandlers {
		h := handler
		txnList, err := h.consensusHandler.getBlockSelectedTransactions(parentHash)
		if err == nil {
			txnCountOk = txnCountOk + 1
			if txnList == nil || len(txnList) < 1 {
				t.Fatalf("failed")
			}

			_, round, _ := h.consensusHandler.getBlockState(parentHash)
			if err != nil {
				t.Fatalf("failed")
			}

			txnHash := GetCombinedTxnHash(parentHash, round, txnList)
			if combinedTxnListHash.IsEqualTo(ZERO_HASH) {
				combinedTxnListHash.CopyFrom(txnHash)
			} else {
				if combinedTxnListHash.IsEqualTo(txnHash) != true {
					t.Fatalf("failed")
				}
			}
		}
	}
	if txnCountOk < 7 {
		t.Fatalf("failed")
	}
}

func TestPacketHandler_split_increasing_txns(t *testing.T) {
	for i := 1; i <= TEST_ITERATIONS; i++ {
		fmt.Println("iteration", i)
		testPacketHandler_split_increasing_txns(t)
	}
}

func testPacketHandler_split_increasing_txns_some_unresponsive(t *testing.T, numVal int, minPass int, responsiveValidators int) {
	numKeys := numVal
	_, p2p, valMap, valDetailsMap := NewConsensusTest(numKeys, 1, t.Name())

	parentHash := getTestParentHash(CurrentConsensusTest.TEST_CONSENSUS_BLOCK_NUMBER)
	proposer, _, _ := getBlockProposer(parentHash, valMap, 1, valDetailsMap, CurrentConsensusTest.TEST_CONSENSUS_BLOCK_NUMBER, common.ZERO_HASH)

	j := 0
	numTxns := 0
	startTime := time.Now().UnixNano() / int64(time.Millisecond)

	for _, handler := range p2p.mockP2pHandlers {
		h := handler
		if h.validator.IsEqualTo(proposer) == true {
			numTxns = numTxns + 1
			txns := make([]common.Hash, numTxns)
			for i := 0; i < numTxns; i++ {
				txns[i] = common.BytesToHash([]byte{byte(j)})
				j = j + 1
			}
			h.SetValidatorTransactions(txns)
			go CurrentConsensusTest.WaitBlockCommit(parentHash, h, t)
			break
		}
	}

	c := 1
	for _, handler := range p2p.mockP2pHandlers {
		h := handler
		if h.validator.IsEqualTo(proposer) == true {
			continue
		}
		if c >= responsiveValidators {
			break
		}
		numTxns = numTxns + 1
		txns := make([]common.Hash, numTxns)
		for i := 0; i < numTxns; i++ {
			txns[i] = common.BytesToHash([]byte{byte(j)})
			j = j + 1
		}
		h.SetValidatorTransactions(txns)
		go CurrentConsensusTest.WaitBlockCommit(parentHash, h, t)
		c = c + 1
	}

	if ValidateTest(valMap, valDetailsMap, startTime, parentHash, p2p, minPass, CurrentConsensusTest.MaxWaitCount*5, map[VoteType]bool{VOTE_TYPE_OK: true}, BLOCK_STATE_RECEIVED_COMMITS, t) == false {
		t.Fatalf("failed")
	}

	txnCountOk := 0
	var combinedTxnListHash common.Hash
	for _, handler := range p2p.mockP2pHandlers {
		h := handler
		txnList, err := h.consensusHandler.getBlockSelectedTransactions(parentHash)
		if err == nil {
			txnCountOk = txnCountOk + 1
			if txnList == nil || len(txnList) < 1 {
				t.Fatalf("failed")
			}

			_, round, _ := h.consensusHandler.getBlockState(parentHash)
			if err != nil {
				t.Fatalf("failed")
			}

			txnHash := GetCombinedTxnHash(parentHash, round, txnList)
			if combinedTxnListHash.IsEqualTo(ZERO_HASH) {
				combinedTxnListHash.CopyFrom(txnHash)
			} else {
				if combinedTxnListHash.IsEqualTo(txnHash) != true {
					t.Fatalf("failed")
				}
			}
		}
	}
	if txnCountOk < minPass {
		t.Fatalf("failed")
	}
}

func TestPacketHandler_split_increasing_txns_some_unresponsive(t *testing.T) {
	for i := 1; i <= TEST_ITERATIONS; i++ {
		fmt.Println("iteration", i)
		testPacketHandler_split_increasing_txns_some_unresponsive(t, 4, 3, 3)
	}
}

func testPacketHandler_packet_loss_txns(t *testing.T) {
	numKeys := 10
	minPass := 7
	_, p2p, valMap, valDetailsMap := NewConsensusTest(numKeys, 1, t.Name())

	parentHash := getTestParentHash(CurrentConsensusTest.TEST_CONSENSUS_BLOCK_NUMBER)

	j := 0
	numTxns := 0
	startTime := time.Now().UnixNano() / int64(time.Millisecond)
	for _, handler := range p2p.mockP2pHandlers {
		numTxns = numTxns + 1
		txns := make([]common.Hash, numTxns)
		for i := 0; i < numTxns; i++ {
			txns[i] = common.BytesToHash([]byte{byte(j)})
			j = j + 1
		}
		h := handler
		handler.SetValidatorTransactions(txns)
		h.networkDetails.packetLoss = 50
		go CurrentConsensusTest.WaitBlockCommit(parentHash, h, t)
	}

	if ValidateTest(valMap, valDetailsMap, startTime, parentHash, p2p, minPass, CurrentConsensusTest.MaxWaitCount*10, map[VoteType]bool{VOTE_TYPE_OK: true}, BLOCK_STATE_RECEIVED_COMMITS, t) == false {
		t.Fatalf("failed")
	}

	txnCountOk := 0
	var combinedTxnListHash common.Hash
	for _, handler := range p2p.mockP2pHandlers {
		h := handler
		txnList, err := h.consensusHandler.getBlockSelectedTransactions(parentHash)
		if err == nil {
			txnCountOk = txnCountOk + 1
			if txnList == nil || len(txnList) < 1 {
				continue
			}

			_, round, _ := h.consensusHandler.getBlockState(parentHash)
			if err != nil {
				t.Fatalf("failed")
			}

			txnHash := GetCombinedTxnHash(parentHash, round, txnList)
			if combinedTxnListHash.IsEqualTo(ZERO_HASH) {
				combinedTxnListHash.CopyFrom(txnHash)
			} else {
				if combinedTxnListHash.IsEqualTo(txnHash) != true {
					t.Fatalf("failed")
				}
			}
		}
	}
	if txnCountOk < minPass {
		t.Fatalf("failed")
	}
}

func TestPacketHandler_packet_loss_txns(t *testing.T) {
	for i := 1; i <= TEST_ITERATIONS; i++ {
		fmt.Println("iteration", i)
		testPacketHandler_packet_loss_txns(t)
	}
}

func testPacketHandler_packet_loss_txns_some_unresponsive(t *testing.T, numVal int, minPass int, responsiveValidators int) {
	numKeys := numVal
	_, p2p, valMap, valDetailsMap := NewConsensusTest(numKeys, 1, t.Name())

	parentHash := getTestParentHash(CurrentConsensusTest.TEST_CONSENSUS_BLOCK_NUMBER)
	proposer, _, _ := getBlockProposer(parentHash, valMap, 1, valDetailsMap, CurrentConsensusTest.TEST_CONSENSUS_BLOCK_NUMBER, common.ZERO_HASH)

	j := 0
	numTxns := 0
	startTime := time.Now().UnixNano() / int64(time.Millisecond)
	//fmt.Println("precommit", crypto.Keccak256Hash(ZERO_HASH.Bytes(), []byte{byte(VOTE_TYPE_NIL)}))

	for _, handler := range p2p.mockP2pHandlers {
		h := handler
		if h.validator.IsEqualTo(proposer) == true {
			numTxns = numTxns + 1
			txns := make([]common.Hash, numTxns)
			for i := 0; i < numTxns; i++ {
				txns[i] = common.BytesToHash([]byte{byte(j)})
				j = j + 1
			}
			h.SetValidatorTransactions(txns)
			h.networkDetails.packetLoss = 50
			go CurrentConsensusTest.WaitBlockCommit(parentHash, h, t)
			break
		}
	}

	c := 1
	for _, handler := range p2p.mockP2pHandlers {
		h := handler
		if h.validator.IsEqualTo(proposer) == true {
			continue
		}
		if c >= responsiveValidators {
			break
		}
		numTxns = numTxns + 1
		txns := make([]common.Hash, numTxns)
		for i := 0; i < numTxns; i++ {
			txns[i] = common.BytesToHash([]byte{byte(j)})
			j = j + 1
		}
		handler.SetValidatorTransactions(txns)
		go CurrentConsensusTest.WaitBlockCommit(parentHash, h, t)
		c = c + 1
	}

	fmt.Println("c", c)

	if ValidateTest(valMap, valDetailsMap, startTime, parentHash, p2p, minPass, CurrentConsensusTest.MaxWaitCount*5, map[VoteType]bool{VOTE_TYPE_OK: true, VOTE_TYPE_NIL: true}, BLOCK_STATE_RECEIVED_COMMITS, t) == false {
		t.Fatalf("failed")
	}

	txnCountOk := 0
	nilVoteCount := 0
	var combinedTxnListHash common.Hash
	for _, handler := range p2p.mockP2pHandlers {
		h := handler
		state, round, err := h.consensusHandler.getBlockState(parentHash)
		if err != nil {
			t.Fatalf("failed")
		}
		if state != BLOCK_STATE_RECEIVED_COMMITS {
			continue
		}

		vote, err := h.consensusHandler.getBlockVote(parentHash)
		if err != nil {
			t.Fatalf("failed")
		}

		if vote == VOTE_TYPE_NIL {
			nilVoteCount = nilVoteCount + 1
			continue
		}

		txnList, err := h.consensusHandler.getBlockSelectedTransactions(parentHash)
		if err == nil {
			txnCountOk = txnCountOk + 1
			if txnList == nil {
				t.Fatalf("failed")
			}
			if len(txnList) < 1 {
				return
			}

			txnHash := GetCombinedTxnHash(parentHash, round, txnList)
			if combinedTxnListHash.IsEqualTo(ZERO_HASH) {
				combinedTxnListHash.CopyFrom(txnHash)
			} else {
				if combinedTxnListHash.IsEqualTo(txnHash) != true {
					t.Fatalf("failed")
				}
			}
		}
	}
	if txnCountOk < minPass && nilVoteCount < minPass {
		t.Fatalf("failed")
	}
}

func TestPacketHandler_packet_loss_txns_some_unresponsive(t *testing.T) {
	for i := 1; i <= TEST_ITERATIONS; i++ {
		fmt.Println("iteration", i)
		testPacketHandler_packet_loss_txns_some_unresponsive(t, 10, 7, 7)
	}
}

func PrintState(parentHash common.Hash, mockP2pHandlers map[common.Address]*MockP2PHandler, startTime int64) {
	var roundMap map[byte]int32
	var roundStateMap map[byte]map[BlockRoundState]int32
	var roundVoteMap map[byte]map[VoteType]int32

	roundStateMap = make(map[byte]map[BlockRoundState]int32)
	roundVoteMap = make(map[byte]map[VoteType]int32)

	roundMap = make(map[byte]int32)

	for _, handler := range mockP2pHandlers {
		state, round, _ := handler.consensusHandler.getBlockState(parentHash)
		vote, _ := handler.consensusHandler.getBlockVote(parentHash)
		fmt.Println("   validator", handler.validator, "vote", vote, "round", round, "state", state)
		var i byte
		for i = 1; i <= round; i++ {
			roundState, voteType, voteCount, _ := handler.consensusHandler.getBlockRoundState(parentHash, i)
			fmt.Println("       ", "round", i, "roundState", roundState, "VoteType", voteType, "voteCount", voteCount)
		}

		roundCount, ok := roundMap[round]
		if ok == false {
			roundMap[round] = 1
			roundStateMap[round] = make(map[BlockRoundState]int32)
			roundVoteMap[round] = make(map[VoteType]int32)

			roundStateMap[round][state] = 1
			roundVoteMap[round][vote] = 1
		} else {
			roundMap[round] = roundCount + 1
			roundStateMap[round][state] = roundStateMap[round][state] + 1
			roundVoteMap[round][vote] = roundVoteMap[round][vote] + 1
		}
	}

	for r, i := range roundMap {
		fmt.Println("round", r, "count", i)

		for s, j := range roundStateMap[r] {
			fmt.Println("     state", s, "count", j)
		}

		for v, k := range roundVoteMap[r] {
			fmt.Println("     VoteType", v, "count", k)
		}

		if r > 1 {
			for _, handler := range mockP2pHandlers {
				roundDetails, _ := handler.consensusHandler.getBlockRound(parentHash, r)
				if roundDetails != nil {
					fmt.Println("     round reason", "val", handler.consensusHandler.account.Address, "reason", roundDetails.newRoundReason)
				}
			}
		}
	}

	endTime := time.Now().UnixNano() / int64(time.Millisecond)
	timeTaken := endTime - startTime
	fmt.Println("timeTaken ms", timeTaken)
}

func TestPacketHandler_packet_loss_txns_some_unresponsive_extended(t *testing.T) {
	for i := 1; i <= TEST_ITERATIONS; i++ {
		fmt.Println("iteration", i)
		testPacketHandler_packet_loss_txns_some_unresponsive(t, 10, 7, 7)
	}
}

func TestBlockProposalTime(t *testing.T) {
	for i := uint64(0); i < 1000000000; i += 256 {
		if GetProposalTime(i) == 0 {
			fmt.Println(i)
			t.Fatalf("failed 1")
		}
	}

	t1 := GetProposalTime(256)
	tm := time.Unix(int64(t1), 0)
	fmt.Println(tm)

	if tm.Second() != 0 || tm.Nanosecond() != 0 {
		t.Fatalf("failed 2")
	}

	val := tm.Unix()
	if val%60 != 0 {
		t.Fatalf("failed 3")
	}

	if GetProposalTime(1) == 0 {
		t.Fatalf("failed 4")
	}
}

func TestVerifyBlockProposalTime(t *testing.T) {
	if VerifyBlockProposalTime(1, GetProposalTime(1)) == false {
		t.Fatalf("failed 1")
	}

	if VerifyBlockProposalTime(256, GetProposalTime(256)) == false {
		t.Fatalf("failed 2")
	}

	if VerifyBlockProposalTime(2, GetProposalTime(2)) == false {
		t.Fatalf("failed 3")
	}

	if VerifyBlockProposalTime(1, GetProposalTime(1)+1) == true {
		t.Fatalf("failed 4")
	}

	if VerifyBlockProposalTime(defaults.DefaultConfig.PosConfig.BLOCK_TIME_ORIG_START_BLOCK, GetProposalTime(defaults.DefaultConfig.PosConfig.BLOCK_TIME_ORIG_START_BLOCK)) == false {
		t.Fatalf("failed 5")
	}
}

func TestVerifyBlockProposalTimeConsensus(t *testing.T) {
	if VerifyBlockProposalTimeConsensus(1, GetProposalTime(1)) == false {
		t.Fatalf("failed 1")
	}

	if VerifyBlockProposalTimeConsensus(256, GetProposalTime(256)) == false {
		t.Fatalf("failed 2")
	}

	if VerifyBlockProposalTimeConsensus(2, GetProposalTime(2)) == false {
		t.Fatalf("failed 3")
	}

	if VerifyBlockProposalTimeConsensus(1, GetProposalTime(2)) == true {
		t.Fatalf("failed 4")
	}

	if VerifyBlockProposalTimeConsensus(1, GetProposalTime(1)+1) == true {
		t.Fatalf("failed 5")
	}

	tm := time.Now().UTC().Add(time.Minute * time.Duration(1)).Unix()
	if tm%60 != 0 {
		tm = tm - (tm % 60)
	}
	if VerifyBlockProposalTimeConsensus(1, uint64(tm)) == false {
		t.Fatalf("failed 6")
	}

	tm = time.Now().UTC().Add(time.Minute * time.Duration(2)).Unix()
	if tm%60 != 0 {
		tm = tm - (tm % 60)
	}
	if VerifyBlockProposalTimeConsensus(1, uint64(tm)) == false {
		t.Fatalf("failed 7")
	}

	tm = time.Now().UTC().Add(time.Minute * time.Duration(3)).Unix()
	if tm%60 != 0 {
		tm = tm - (tm % 60)
	}
	if VerifyBlockProposalTimeConsensus(1, uint64(tm)) == false {
		t.Fatalf("failed 8")
	}

	tm = time.Now().UTC().Add(time.Minute * time.Duration(4)).Unix()
	if tm%60 != 0 {
		tm = tm - (tm % 60)
	}
	if VerifyBlockProposalTimeConsensus(1, uint64(tm)) == true {
		t.Fatalf("failed 9")
	}

	tm = time.Now().UTC().Add(time.Minute * time.Duration(-1)).Unix()
	if tm%60 != 0 {
		tm = tm - (tm % 60)
	}
	if VerifyBlockProposalTimeConsensus(1, uint64(tm)) == false {
		t.Fatalf("failed 10")
	}

	tm = time.Now().UTC().Add(time.Minute * time.Duration(-2)).Unix()
	if tm%60 != 0 {
		tm = tm - (tm % 60)
	}
	if VerifyBlockProposalTimeConsensus(1, uint64(tm)) == false {
		t.Fatalf("failed 11")
	}

	tm = time.Now().UTC().Add(time.Minute * time.Duration(-3)).Unix()
	if tm%60 != 0 {
		tm = tm - (tm % 60)
	}
	if VerifyBlockProposalTimeConsensus(1, uint64(tm)) == false {
		t.Fatalf("failed 12")
	}

	tm = time.Now().UTC().Add(time.Minute * time.Duration(-4)).Unix()
	if tm%60 != 0 {
		tm = tm - (tm % 60)
	}
	if VerifyBlockProposalTimeConsensus(1, uint64(tm)) == true {
		t.Fatalf("failed 13")
	}

	tm = time.Now().UTC().Add(time.Minute * time.Duration(1)).Unix()
	if tm%60 != 0 {
		tm = tm - (tm % 60)
	}
	if VerifyBlockProposalTimeConsensus(defaults.DefaultConfig.PosConfig.BLOCK_TIME_ORIG_START_BLOCK, uint64(tm)) == false {
		t.Fatalf("failed 14")
	}
}

func TestGranularBlockTime(t *testing.T) {
	granularStartBlock := defaults.DefaultConfig.PosConfig.GranularBlockTimeStartBlock
	granularity := defaults.DefaultConfig.PosConfig.BlockTimeGranularity
	preForkBlock := granularStartBlock - 1

	if granularity <= 0 || granularity >= 60 || 60%granularity != 0 {
		t.Fatalf("configured granularity must be a positive divisor of 60 below 60: %d", granularity)
	}

	// Granularity helper boundaries.
	if GetBlockTimeGranularity(preForkBlock) != 60 {
		t.Fatalf("expected 60s granularity below fork block")
	}
	if GetBlockTimeGranularity(granularStartBlock) != granularity {
		t.Fatalf("expected %ds granularity at fork block", granularity)
	}
	if GetBlockTimeGranularity(granularStartBlock+1000) != granularity {
		t.Fatalf("expected %ds granularity above fork block", granularity)
	}

	// Proposal time at/after fork is aligned to the configured granularity.
	postTime := GetProposalTime(granularStartBlock)
	if postTime == 0 || int64(postTime)%granularity != 0 {
		t.Fatalf("post-fork proposal time not %ds aligned: %d", granularity, postTime)
	}

	// Proposal time before fork stays minute aligned.
	preTime := GetProposalTime(preForkBlock)
	if preTime == 0 || preTime%60 != 0 {
		t.Fatalf("pre-fork proposal time not minute aligned: %d", preTime)
	}
	if 256 < granularStartBlock && GetProposalTime(256)%60 != 0 {
		t.Fatalf("block 256 proposal time not minute aligned")
	}

	// Round-trip verification at the fork block.
	if VerifyBlockProposalTime(granularStartBlock, GetProposalTime(granularStartBlock)) == false {
		t.Fatalf("VerifyBlockProposalTime round-trip failed at fork block")
	}
	if VerifyBlockProposalTimeConsensus(granularStartBlock, GetProposalTime(granularStartBlock)) == false {
		t.Fatalf("VerifyBlockProposalTimeConsensus round-trip failed at fork block")
	}

	// A granularity-aligned but non-minute-aligned time near now is accepted post-fork.
	minuteAligned := time.Now().UTC().Unix()
	if minuteAligned%60 != 0 {
		minuteAligned = minuteAligned - (minuteAligned % 60)
	}
	alignedNonMinute := uint64(minuteAligned + granularity) // divisible by granularity, not by 60
	if VerifyBlockProposalTime(granularStartBlock, alignedNonMinute) == false {
		t.Fatalf("VerifyBlockProposalTime should accept %ds-aligned time post-fork", granularity)
	}
	if VerifyBlockProposalTimeConsensus(granularStartBlock, alignedNonMinute) == false {
		t.Fatalf("VerifyBlockProposalTimeConsensus should accept %ds-aligned time post-fork", granularity)
	}

	// The same aligned non-minute time is rejected before the fork (60s rule).
	if VerifyBlockProposalTime(preForkBlock, alignedNonMinute) == true {
		t.Fatalf("VerifyBlockProposalTime should reject non-minute time pre-fork")
	}
	if VerifyBlockProposalTimeConsensus(preForkBlock, alignedNonMinute) == true {
		t.Fatalf("VerifyBlockProposalTimeConsensus should reject non-minute time pre-fork")
	}

	// Times that are not granularity-aligned are rejected post-fork. With a
	// granularity of 1 every second is aligned, so there is nothing to reject.
	if granularity > 1 {
		if VerifyBlockProposalTime(granularStartBlock, GetProposalTime(granularStartBlock)+1) == true {
			t.Fatalf("VerifyBlockProposalTime should reject +1s time post-fork")
		}
		if VerifyBlockProposalTimeConsensus(granularStartBlock, alignedNonMinute+1) == true {
			t.Fatalf("VerifyBlockProposalTimeConsensus should reject +1s time post-fork")
		}
	}
	if granularity > 2 {
		if VerifyBlockProposalTime(granularStartBlock, GetProposalTime(granularStartBlock)+2) == true {
			t.Fatalf("VerifyBlockProposalTime should reject +2s time post-fork")
		}
	}
}

func Test_consensuspacket_negative(t *testing.T) {
	numKeys := 4
	_, p2p, _, _ := NewConsensusTest(numKeys, 1, t.Name())

	for _, handler := range p2p.mockP2pHandlers {
		h := handler

		var p0 eth.ConsensusPacket
		err := h.consensusHandler.HandleConsensusPacket(&p0, handler.localPeerId)
		if err == nil {
			t.Fatalf("failed1")
		}

		p1 := eth.ConsensusPacket{}
		err = h.consensusHandler.HandleConsensusPacket(&p1, handler.localPeerId)

		if err == nil {
			t.Fatalf("failed2")
		}

		p2 := eth.ConsensusPacket{
			Signature: make([]byte, 10),
		}

		err = h.consensusHandler.HandleConsensusPacket(&p2, handler.localPeerId)

		if err == nil {
			t.Fatalf("failed3")
		}

		p3 := eth.ConsensusPacket{
			ConsensusData: make([]byte, 10),
		}

		err = h.consensusHandler.HandleConsensusPacket(&p3, handler.localPeerId)

		if err == nil {
			t.Fatalf("failed4")
		}

		p4 := eth.ConsensusPacket{
			Signature:     make([]byte, 10),
			ConsensusData: make([]byte, 0),
		}

		err = h.consensusHandler.HandleConsensusPacket(&p4, handler.localPeerId)

		if err == nil {
			t.Fatalf("failed5")
		}

		p5 := eth.ConsensusPacket{
			Signature:     make([]byte, 0),
			ConsensusData: make([]byte, 10),
		}

		err = h.consensusHandler.HandleConsensusPacket(&p5, handler.localPeerId)

		if err == nil {
			t.Fatalf("failed6")
		}
	}

}

func Test_requestconsensuspacket_negative(t *testing.T) {
	numKeys := 4
	_, p2p, _, _ := NewConsensusTest(numKeys, 1, t.Name())

	for _, handler := range p2p.mockP2pHandlers {
		h := handler

		var p0 eth.RequestConsensusDataPacket
		_, err := h.consensusHandler.HandleRequestConsensusDataPacket(&p0)
		if err == nil {
			t.Fatalf("failed1")
		}

		p1 := eth.RequestConsensusDataPacket{}
		_, err = h.consensusHandler.HandleRequestConsensusDataPacket(&p1)

		if err == nil {
			t.Fatalf("failed2")
		}

		p2 := eth.RequestConsensusDataPacket{
			RequestData: make([]byte, 0),
		}

		_, err = h.consensusHandler.HandleRequestConsensusDataPacket(&p2)

		if err == nil {
			t.Fatalf("failed3")
		}
	}
}

func Test_shouldSignFull(t *testing.T) {
	for i := uint64(0); i < defaults.DefaultConfig.PosConfig.FULL_SIGN_PROPOSAL_CUTOFF_BLOCK; i++ {
		if shouldSignFull(uint64(i)) == true {
			t.Fatalf("failed 1")
		}
	}

	for i := defaults.DefaultConfig.PosConfig.FULL_SIGN_PROPOSAL_CUTOFF_BLOCK; i < defaults.DefaultConfig.PosConfig.FULL_SIGN_PROPOSAL_CUTOFF_BLOCK*100; i += defaults.DefaultConfig.PosConfig.FULL_SIGN_PROPOSAL_FREQUENCY_BLOCKS {
		if shouldSignFull(uint64(i)) == false {
			t.Fatalf("failed 2")
		}
	}

	for i := defaults.DefaultConfig.PosConfig.FULL_SIGN_PROPOSAL_CUTOFF_BLOCK + 1; i < defaults.DefaultConfig.PosConfig.FULL_SIGN_PROPOSAL_CUTOFF_BLOCK+defaults.DefaultConfig.PosConfig.FULL_SIGN_PROPOSAL_FREQUENCY_BLOCKS-1; i++ {
		if shouldSignFull(uint64(i)) == true {
			t.Fatalf("failed 3")
		}
	}
}

func TestPacketHandler_basic_fullsign(t *testing.T) {
	fmt.Println("TestPacketHandler_basic_fullsign starting")
	for i := 1; i <= TEST_ITERATIONS; i++ {
		fmt.Println("iteration", i)
		testPacketHandler_basic(4, defaults.DefaultConfig.PosConfig.FULL_SIGN_PROPOSAL_CUTOFF_BLOCK, t)
	}

	fmt.Println("TestPacketHandler_basic_fullsign done")
}

func TestPacketHandler_breakglass(t *testing.T) {
	fmt.Println("TestPacketHandler_breakglass starting")

	breakglassBlock := uint64(5000000)
	if err := defaults.SetCryptoBreakGlassBlock(0); err != nil {
		t.Fatalf("failed reset breakglass: %v", err)
	}
	if err := defaults.SetCryptoBreakGlassBlock(breakglassBlock); err != nil {
		t.Fatalf("failed set breakglass: %v", err)
	}
	if defaults.IsCryptoBreakglassMode(breakglassBlock) == false {
		t.Fatalf("failed IsCryptoBreakglassMode")
		return
	}
	fmt.Println("TEST_CONSENSUS_BLOCK_NUMBER", breakglassBlock)
	for i := 1; i <= TEST_ITERATIONS; i++ {
		fmt.Println("iteration", i)
		testPacketHandler_basic(4, breakglassBlock, t)
	}

	time.Sleep(10 * time.Second) //to allow for leftover packets to be processed, if any

	err := defaults.SetCryptoBreakGlassBlock(0)
	if err != nil {
		t.Fatalf("failed")
	}
	defaults.SetCryptoSigningMode(byte(crypto.DILITHIUM_ED25519_SPHINCS_COMPACT_ID))
	fmt.Println("TestPacketHandler_breakglass done")

	fmt.Println("testPacketHandler_basic sanity check starting")
	testPacketHandler_basic(4, 1, t)
	fmt.Println("testPacketHandler_basic sanity check done")
}
