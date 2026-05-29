package engine

type KeyPair struct {
	S  []byte // private
	W1 []byte // public G1
	W2 []byte // public G2
}

type Rand = func() byte

type CurveEngine interface {
	SetRandomProvider(rand Rand)

	GetBGS() int
	GetBFS() int
	GetG1S() int
	GetG2S() int
	GetSecretKeySize() int
	GetPublicKeySize() int

	KeyPairFromBytes(S []byte) (*KeyPair, error)
	KeyPairGenerateIKM(IKM []byte) (*KeyPair, error)
	KeyPairGenerate() (*KeyPair, error)
	GeneratePublicKey(S []byte) ([]byte, error)

	Sign(M []byte, S []byte) (*Signature1, error)
	VerifyL1(sig *Signature1, M []byte, W1 []byte) bool
	VerifyL2(sig *Signature2, M []byte, W1 []byte) bool

	Signature1FromBytes(data []byte) *Signature1
	Signature2FromBytes(data []byte) *Signature2

	PrsResigningKey(SignerW2 []byte, ReSignerS []byte) ([]byte, error)
	PrsResign(inSig *Signature1, M []byte, SignerW1 []byte, RK []byte) (*Signature2, error)
}
