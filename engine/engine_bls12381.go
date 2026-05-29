package engine

import (
	"crypto/rand"
	"errors"

	"go.bryk.io/miracl/core"
	"go.bryk.io/miracl/core/BLS12381"
)

var (
	errInvalidPrivateKey = errors.New("invalid private key")
	errInvalidPublicKey  = errors.New("invalid public key")
	errInvalidSignature  = errors.New("invalid signature")
)

const g2HashDST = "PRS_LV_BLS12381G2_XMD:SHA-256_SSWU_RO_V1_"

type CurveEngineBls12381Impl struct {
	CurveEngine
	rand Rand
}

func ceil(a int, b int) int {
	return (((a)-1)/(b) + 1)
}

func NewBLS12381Engine() (*CurveEngineBls12381Impl, error) {
	r := core.NewRAND()

	buf := make([]byte, 1024)
	if _, err := rand.Read(buf); err != nil {
		return nil, err
	}
	r.Seed(len(buf), buf)

	rf := func() byte {
		return r.GetByte()
	}

	return &CurveEngineBls12381Impl{
		rand: rf,
	}, nil
}

func (e *CurveEngineBls12381Impl) SetRandomProvider(rand Rand) {
	e.rand = rand
}

func (e *CurveEngineBls12381Impl) GetBGS() int {
	return BLS12381.BGS
}

func (e *CurveEngineBls12381Impl) GetBFS() int {
	return BLS12381.BFS
}

func (e *CurveEngineBls12381Impl) GetG1S() int {
	return BLS12381.BFS + 1
}

func (e *CurveEngineBls12381Impl) GetG2S() int {
	return 2*BLS12381.BFS + 1
}

func (e *CurveEngineBls12381Impl) GetSecretKeySize() int {
	return e.GetBGS()
}

func (e *CurveEngineBls12381Impl) GetPublicKeySize() int {
	return e.GetG1S()
}

func (e *CurveEngineBls12381Impl) BIGCurveOrder() *BLS12381.BIG {
	return BLS12381.NewBIGints(BLS12381.CURVE_Order)
}

func (e *CurveEngineBls12381Impl) BIGToTrimmedBytes(big *BLS12381.BIG) []byte {
	buffer := make([]byte, BLS12381.BGS)
	size := big.Nbits()
	temp := size % 8
	if temp > 0 {
		size += 8 - temp
	}
	size /= 8
	big.ToBytes(buffer)
	prefix := len(buffer) - size
	if prefix < 0 {
		prefix = 0
	}
	return buffer[prefix:]
}

func (e *CurveEngineBls12381Impl) scalarToFixedBytes(big *BLS12381.BIG) []byte {
	buffer := make([]byte, BLS12381.BGS)
	big.ToBytes(buffer)
	return buffer
}

func (e *CurveEngineBls12381Impl) scalarIsZero(big *BLS12381.BIG) bool {
	buf := e.scalarToFixedBytes(big)
	for _, b := range buf {
		if b != 0 {
			return false
		}
	}
	return true
}

func (e *CurveEngineBls12381Impl) normalizeScalar(data []byte) (*BLS12381.BIG, error) {
	if len(data) == 0 {
		return nil, errInvalidPrivateKey
	}

	s := BLS12381.DBIG_fromBytes(data).Mod(e.BIGCurveOrder())
	if e.scalarIsZero(s) {
		s = s.Plus(BLS12381.NewBIGint(1))
		s.Mod(e.BIGCurveOrder())
	}
	if e.scalarIsZero(s) {
		return nil, errInvalidPrivateKey
	}
	return s, nil
}

func (e *CurveEngineBls12381Impl) randomScalar() *BLS12381.BIG {
	buf := make([]byte, e.GetBGS()+16)
	for {
		for i := range buf {
			buf[i] = e.rand()
		}
		s, err := e.normalizeScalar(buf)
		if err == nil {
			return s
		}
	}
}

func hashToFieldFP2(msg []byte, count int, dst []byte) []*BLS12381.FP2 {
	q := BLS12381.NewBIGints(BLS12381.Modulus)
	nbq := q.Nbits()
	L := ceil(nbq+BLS12381.AESKEY*8, 8)
	okm := core.XMD_Expand(core.MC_SHA2, BLS12381.HASH_TYPE, count*2*L, dst, msg)

	result := make([]*BLS12381.FP2, 0, count)
	for i := 0; i < count; i++ {
		c0 := BLS12381.DBIG_fromBytes(okm[(2*i)*L : (2*i+1)*L]).Mod(q)
		c1 := BLS12381.DBIG_fromBytes(okm[(2*i+1)*L : (2*i+2)*L]).Mod(q)
		result = append(result, BLS12381.NewFP2bigs(c0, c1))
	}

	return result
}

func hashMessageToG2(msg []byte) *BLS12381.ECP2 {
	u := hashToFieldFP2(msg, 2, []byte(g2HashDST))

	p := BLS12381.ECP2_map2point(u[0])
	p1 := BLS12381.ECP2_map2point(u[1])
	p.Add(p1)
	p.Cfp()
	p.Affine()
	return p
}

func (e *CurveEngineBls12381Impl) KeyPairFromBytes(S []byte) (*KeyPair, error) {
	s, err := e.normalizeScalar(S)
	if err != nil {
		return nil, err
	}

	kp := &KeyPair{
		S:  e.scalarToFixedBytes(s),
		W1: make([]byte, e.GetG1S()),
		W2: make([]byte, e.GetG2S()),
	}

	g1 := BLS12381.ECP_generator()
	g2 := BLS12381.ECP2_generator()

	BLS12381.G1mul(g1, s).ToBytes(kp.W1, true)
	BLS12381.G2mul(g2, s).ToBytes(kp.W2, true)

	return kp, nil
}

func (e *CurveEngineBls12381Impl) KeyPairGenerateIKM(IKM []byte) (*KeyPair, error) {
	r := e.BIGCurveOrder()
	nbr := r.Nbits()
	L := ceil(3*ceil(nbr, 8), 2)
	LEN := core.InttoBytes(L, 2)

	SALT := []byte("BLS-SIG-KEYGEN-SALT-")
	PRK := core.HKDF_Extract(core.MC_SHA2, 32, SALT, IKM)
	OKM := core.HKDF_Expand(core.MC_SHA2, 32, L, PRK, LEN)

	return e.KeyPairFromBytes(OKM)
}

func (e *CurveEngineBls12381Impl) KeyPairGenerate() (*KeyPair, error) {
	IKM := make([]byte, 64)
	for i := range IKM {
		IKM[i] = e.rand()
	}

	return e.KeyPairGenerateIKM(IKM)
}

func (e *CurveEngineBls12381Impl) GeneratePublicKey(S []byte) ([]byte, error) {
	kp, err := e.KeyPairFromBytes(S)
	if err != nil {
		return nil, err
	}
	return kp.W1, nil
}

func (e *CurveEngineBls12381Impl) decodeG1(data []byte) (*BLS12381.ECP, bool) {
	if len(data) != e.GetG1S() {
		return nil, false
	}
	p := BLS12381.ECP_fromBytes(data)
	if p == nil || p.Is_infinity() || !BLS12381.G1member(p) {
		return nil, false
	}
	return p, true
}

func (e *CurveEngineBls12381Impl) decodeG2(data []byte) (*BLS12381.ECP2, bool) {
	if len(data) != e.GetG2S() {
		return nil, false
	}
	p := BLS12381.ECP2_fromBytes(data)
	if p == nil || p.Is_infinity() || !BLS12381.G2member(p) {
		return nil, false
	}
	return p, true
}

func (e *CurveEngineBls12381Impl) Sign(M []byte, S []byte) (*Signature1, error) {
	s, err := e.normalizeScalar(S)
	if err != nil {
		return nil, err
	}

	sigPoint := BLS12381.G2mul(hashMessageToG2(M), s)
	sigBytes := make([]byte, e.GetG2S())
	sigPoint.ToBytes(sigBytes, true)

	return &Signature1{
		R: sigBytes,
		S: nil,
	}, nil
}

func (e *CurveEngineBls12381Impl) VerifyL1(sig *Signature1, M []byte, W1 []byte) bool {
	publicKey, ok := e.decodeG1(W1)
	if !ok {
		return false
	}

	sigPoint, ok := e.decodeG2(sig.R)
	if !ok {
		return false
	}

	h := hashMessageToG2(M)

	left := BLS12381.Fexp(BLS12381.Ate(sigPoint, BLS12381.ECP_generator()))
	right := BLS12381.Fexp(BLS12381.Ate(h, publicKey))
	return left.Equals(right)
}

func (e *CurveEngineBls12381Impl) PrsResigningKey(SignerW2 []byte, ReSignerS []byte) ([]byte, error) {
	signerW2, ok := e.decodeG2(SignerW2)
	if !ok {
		return nil, errInvalidPublicKey
	}

	targetSecret, err := e.normalizeScalar(ReSignerS)
	if err != nil {
		return nil, err
	}

	order := e.BIGCurveOrder()
	targetSecret.Invmodp(order)
	rkPoint := BLS12381.G2mul(signerW2, targetSecret)

	rk := make([]byte, e.GetG2S())
	rkPoint.ToBytes(rk, true)
	return rk, nil
}

func (e *CurveEngineBls12381Impl) PrsResign(inSig *Signature1, M []byte, SignerW1 []byte, RK []byte) (*Signature2, error) {
	if !e.VerifyL1(inSig, M, SignerW1) {
		return nil, errInvalidSignature
	}

	sigPoint, ok := e.decodeG2(inSig.R)
	if !ok {
		return nil, errInvalidSignature
	}
	signerW1, ok := e.decodeG1(SignerW1)
	if !ok {
		return nil, errInvalidPublicKey
	}
	rkPoint, ok := e.decodeG2(RK)
	if !ok {
		return nil, errInvalidPublicKey
	}

	t := e.randomScalar()

	sigma0 := BLS12381.G2mul(sigPoint, t)
	sigma1 := BLS12381.G1mul(signerW1, t)
	sigma2 := BLS12381.G2mul(rkPoint, t)

	sigma0Bytes := make([]byte, e.GetG2S())
	sigma1Bytes := make([]byte, e.GetG1S())
	sigma2Bytes := make([]byte, e.GetG2S())
	sigma0.ToBytes(sigma0Bytes, true)
	sigma1.ToBytes(sigma1Bytes, true)
	sigma2.ToBytes(sigma2Bytes, true)

	return &Signature2{
		S0: sigma0Bytes,
		S1: sigma1Bytes,
		S2: sigma2Bytes,
	}, nil
}

func (e *CurveEngineBls12381Impl) parseSignature2(sig *Signature2) (*BLS12381.ECP2, *BLS12381.ECP, *BLS12381.ECP2, bool) {
	if sig == nil || len(sig.S0) != e.GetG2S() || len(sig.S1) != e.GetG1S() || len(sig.S2) != e.GetG2S() {
		return nil, nil, nil, false
	}

	sigma0, ok := e.decodeG2(sig.S0)
	if !ok {
		return nil, nil, nil, false
	}
	sigma1, ok := e.decodeG1(sig.S1)
	if !ok {
		return nil, nil, nil, false
	}
	sigma2, ok := e.decodeG2(sig.S2)
	if !ok {
		return nil, nil, nil, false
	}

	return sigma0, sigma1, sigma2, true
}

func (e *CurveEngineBls12381Impl) VerifyL2(sig *Signature2, M []byte, W1 []byte) bool {
	publicKey, ok := e.decodeG1(W1)
	if !ok {
		return false
	}

	sigma0, sigma1, sigma2, ok := e.parseSignature2(sig)
	if !ok {
		return false
	}

	h := hashMessageToG2(M)

	firstLeft := BLS12381.Fexp(BLS12381.Ate(sigma0, BLS12381.ECP_generator()))
	firstRight := BLS12381.Fexp(BLS12381.Ate(h, sigma1))
	if !firstLeft.Equals(firstRight) {
		return false
	}

	secondLeft := BLS12381.Fexp(BLS12381.Ate(sigma2, publicKey))
	secondRight := BLS12381.Fexp(BLS12381.Ate(BLS12381.ECP2_generator(), sigma1))
	return secondLeft.Equals(secondRight)
}

func (e *CurveEngineBls12381Impl) Signature1FromBytes(data []byte) *Signature1 {
	result := &Signature1{
		R: make([]byte, e.GetG2S()),
	}
	copy(result.R, data)
	return result
}

func (e *CurveEngineBls12381Impl) Signature2FromBytes(data []byte) *Signature2 {
	result := &Signature2{
		S0: make([]byte, e.GetG2S()),
		S1: make([]byte, e.GetG1S()),
		S2: make([]byte, e.GetG2S()),
	}
	copy(result.S0, data[0:len(result.S0)])
	copy(result.S1, data[len(result.S0):len(result.S0)+len(result.S1)])
	copy(result.S2, data[len(result.S0)+len(result.S1):])

	return result
}
