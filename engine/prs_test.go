package engine

import (
	"bytes"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func deterministicRand() Rand {
	var next byte = 1
	return func() byte {
		b := next
		next++
		return b
	}
}

func Test_BLS12381_EndToEnd(t *testing.T) {
	e, err := NewBLS12381Engine()
	if err != nil {
		t.Fatal(err)
	}
	e.SetRandomProvider(deterministicRand())

	alice, err := e.KeyPairGenerate()
	if err != nil {
		t.Fatal(err)
	}
	bob, err := e.KeyPairGenerate()
	if err != nil {
		t.Fatal(err)
	}

	message := []byte("hello world")

	s1, err := e.Sign(message, alice.S)
	if err != nil {
		t.Fatal(err)
	}
	assert.True(t, e.VerifyL1(s1, message, alice.W1))
	assert.False(t, e.VerifyL1(s1, []byte("tampered"), alice.W1))

	rekey, err := e.PrsResigningKey(alice.W2, bob.S)
	if err != nil {
		t.Fatal(err)
	}

	s2, err := e.PrsResign(s1, message, alice.W1, rekey)
	if err != nil {
		t.Fatal(err)
	}

	assert.True(t, e.VerifyL2(s2, message, bob.W1))
	assert.False(t, e.VerifyL2(s2, message, alice.W1))
	assert.False(t, e.VerifyL2(s2, []byte("tampered"), bob.W1))
}

func Test_BLS12381_Serialization(t *testing.T) {
	e, err := NewBLS12381Engine()
	if err != nil {
		t.Fatal(err)
	}
	e.SetRandomProvider(deterministicRand())

	alice, err := e.KeyPairGenerate()
	if err != nil {
		t.Fatal(err)
	}
	bob, err := e.KeyPairGenerate()
	if err != nil {
		t.Fatal(err)
	}

	message := []byte("serialization test")

	s1, err := e.Sign(message, alice.S)
	if err != nil {
		t.Fatal(err)
	}
	s1Decoded := e.Signature1FromBytes(s1.Encode())
	assert.True(t, e.VerifyL1(s1Decoded, message, alice.W1))
	assert.Len(t, s1.Encode(), e.GetG2S())

	rekey, err := e.PrsResigningKey(alice.W2, bob.S)
	if err != nil {
		t.Fatal(err)
	}
	s2, err := e.PrsResign(s1, message, alice.W1, rekey)
	if err != nil {
		t.Fatal(err)
	}
	s2Decoded := e.Signature2FromBytes(s2.Encode())
	assert.True(t, e.VerifyL2(s2Decoded, message, bob.W1))
	assert.Len(t, s2.Encode(), e.GetG2S()+e.GetG1S()+e.GetG2S())
}

func Test_BLS12381_GeneratePublicKey(t *testing.T) {
	e, err := NewBLS12381Engine()
	if err != nil {
		t.Fatal(err)
	}

	kp, err := e.KeyPairGenerate()
	if err != nil {
		t.Fatal(err)
	}

	generated, err := e.GeneratePublicKey(kp.S)
	if err != nil {
		t.Fatal(err)
	}

	assert.Equal(t, kp.W1, generated)
	assert.Equal(t, e.GetPublicKeySize(), len(generated))
}

func Test_BLS12381_KeyPairFromBytes_NormalizesZero(t *testing.T) {
	e, err := NewBLS12381Engine()
	if err != nil {
		t.Fatal(err)
	}

	kp, err := e.KeyPairFromBytes(make([]byte, e.GetSecretKeySize()))
	if err != nil {
		t.Fatal(err)
	}

	assert.False(t, bytes.Equal(kp.S, make([]byte, len(kp.S))))
	assert.Len(t, kp.W1, e.GetG1S())
	assert.Len(t, kp.W2, e.GetG2S())
}

func Test_BLS12381_Random(t *testing.T) {
	e, err := NewBLS12381Engine()
	if err != nil {
		t.Fatal(err)
	}

	message := []byte("HELLO WORLD")

	totalKeyPairGen := int64(0)
	totalReSignKey := int64(0)
	totalSign := int64(0)
	totalVerifyFirst := int64(0)
	totalReSign := int64(0)
	totalVerifySecond := int64(0)

	iterations := 10
	for i := 0; i < iterations; i++ {
		start := time.Now()
		alice, err := e.KeyPairGenerate()
		if err != nil {
			t.Fatal(err)
		}
		bob, err := e.KeyPairGenerate()
		if err != nil {
			t.Fatal(err)
		}
		totalKeyPairGen += time.Since(start).Milliseconds()

		alice2, err := e.KeyPairFromBytes(alice.S)
		if err != nil {
			t.Fatal(err)
		}
		bob2, err := e.KeyPairFromBytes(bob.S)
		if err != nil {
			t.Fatal(err)
		}

		assert.Equal(t, alice.S, alice2.S)
		assert.Equal(t, alice.W1, alice2.W1)
		assert.Equal(t, alice.W2, alice2.W2)
		assert.Equal(t, bob.S, bob2.S)
		assert.Equal(t, bob.W1, bob2.W1)
		assert.Equal(t, bob.W2, bob2.W2)

		start = time.Now()
		rekey, err := e.PrsResigningKey(alice.W2, bob.S)
		totalReSignKey += time.Since(start).Milliseconds()
		if err != nil {
			t.Fatal(err)
		}

		start = time.Now()
		s1, err := e.Sign(message, alice.S)
		totalSign += time.Since(start).Milliseconds()
		if err != nil {
			t.Fatal(err)
		}

		start = time.Now()
		r := e.VerifyL1(s1, message, alice.W1)
		totalVerifyFirst += time.Since(start).Milliseconds()
		assert.True(t, r)

		start = time.Now()
		s2, err := e.PrsResign(s1, message, alice.W1, rekey)
		totalReSign += time.Since(start).Milliseconds()
		if err != nil {
			t.Fatal(err)
		}

		start = time.Now()
		r = e.VerifyL2(s2, message, bob.W1)
		totalVerifySecond += time.Since(start).Milliseconds()
		assert.True(t, r)
	}
}
