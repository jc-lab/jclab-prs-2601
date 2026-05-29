package engine

type Signature1 struct {
	R []byte
	S []byte
}

type Signature2 struct {
	S0 []byte
	S1 []byte
	S2 []byte
}

func (s *Signature1) Encode() []byte {
	output := make([]byte, len(s.R)+len(s.S))
	copy(output, s.R)
	copy(output[len(s.R):], s.S)
	return output
}

func (s *Signature2) Encode() []byte {
	output := make([]byte, len(s.S0)+len(s.S1)+len(s.S2))
	copy(output, s.S0)
	copy(output[len(s.S0):], s.S1)
	copy(output[len(s.S0)+len(s.S1):], s.S2)
	return output
}
