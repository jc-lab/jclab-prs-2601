import {
  generateResigningKey,
  PrivateKey,
  resign,
  sign,
  Signature1,
  Signature2,
  verifyL1,
  verifyL2,
} from './index';

describe('proxy-re-signature test', () => {
  it('verifies signatures produced by the Go engine', () => {
    const message = Buffer.from('hello world');
    const badMessage = Buffer.from('tampered');

    const alice = PrivateKey.fromBytes(Buffer.from('1282a07a980e79ac66b81c6c9f22cf3544fac7f7ddc473e178646d58a88c0c4f', 'hex'));
    const bob = PrivateKey.fromBytes(Buffer.from('341340255f876d1c446080f77ff44ec0518014776cd292df2901a63dd6df7f53', 'hex'));

    const goSignature1 = Signature1.decode(Buffer.from(
      '0214eadb094275198659575cef7435c737c0df73424c37cca1c1eedad9565c854bad47aa03a6d43ece6530846f341e11c805c6a46c57ad5dfa106505e00913a074f0d20c5e85486a491d493133c98cd6f5541e91a895de830377c11772137dfa7e',
      'hex',
    ));
    const goSignature2 = Signature2.decode(Buffer.from(
      '0308b9bccd0d4381b26cc6a9b2fd5fd7e7eb678789ccf139d6d2318c91ed898b547f972ad08d23de1f64e72bb150f2685301925b3588f7101bed0b9bbab9cc03596ee54fa90132f5309680ccf918af58c333e3457b89f3ce1f5d528593af4dc6660310ff5e5a1147c5cb17703b3668369dbc9bf7096937af3ca6a62f8a73cb7d94db826d9cabaa66c1294ebbb1f53b77032a020b8fca96049a9820e9e17dc03fa32f452f714857b26de9301aaf067e5bfbf4eb941ca605a480afc52989d9ac89a8cc940c2bb73e350fd55cad69661ff990921661adddfdce0ec9eee24ca65b653db816b79c96107540c98cdd0481bb8e7f4fb0',
      'hex',
    ));

    expect(verifyL1(alice.getPublicKeyG1(), goSignature1, message)).toBeTruthy();
    expect(verifyL1(alice.getPublicKeyG1(), goSignature1, badMessage)).toBeFalsy();
    expect(verifyL2(bob.getPublicKeyG1(), goSignature2, message)).toBeTruthy();
    expect(verifyL2(alice.getPublicKeyG1(), goSignature2, message)).toBeFalsy();
    expect(verifyL2(bob.getPublicKeyG1(), goSignature2, badMessage)).toBeFalsy();
  });

  it('end to end', () => {
    const message = Buffer.from('hello world');
    const badMessage = Buffer.from('tampered');

    const alice = PrivateKey.fromBytes(Buffer.from('1282a07a980e79ac66b81c6c9f22cf3544fac7f7ddc473e178646d58a88c0c4f', 'hex'));
    const bob = PrivateKey.fromBytes(Buffer.from('341340255f876d1c446080f77ff44ec0518014776cd292df2901a63dd6df7f53', 'hex'));

    const s1 = sign(alice, message);
    expect(verifyL1(alice.getPublicKeyG1(), s1, message)).toBeTruthy();
    expect(verifyL1(alice.getPublicKeyG1(), s1, badMessage)).toBeFalsy();

    const resigningKey = generateResigningKey(alice.getPublicKeyG2(), bob);
    const s2 = resign(resigningKey, s1, message, alice.getPublicKeyG1());

    expect(verifyL2(bob.getPublicKeyG1(), s2, message)).toBeTruthy();
    expect(verifyL2(alice.getPublicKeyG1(), s2, message)).toBeFalsy();
    expect(verifyL2(bob.getPublicKeyG1(), s2, badMessage)).toBeFalsy();
  });

  it('serializes signatures with the new layout', () => {
    const message = Buffer.from('serialization test');
    const alice = PrivateKey.generate();
    const bob = PrivateKey.generate();

    const s1 = sign(alice, message);
    const s1Decoded = Signature1.decode(s1.encode());
    expect(s1.encode()).toHaveLength(97);
    expect(verifyL1(alice.getPublicKeyG1(), s1Decoded, message)).toBeTruthy();

    const resigningKey = generateResigningKey(alice.getPublicKeyG2(), bob);
    const s2 = resign(resigningKey, s1, message, alice.getPublicKeyG1());
    const s2Decoded = Signature2.decode(s2.encode());
    expect(s2.encode()).toHaveLength(243);
    expect(verifyL2(bob.getPublicKeyG1(), s2Decoded, message)).toBeTruthy();
  });

  it('runs random iterations', () => {
    const iterations = 5;
    const message = Buffer.from('hello world');

    for (let i = 0; i < iterations; i++) {
      const alice = PrivateKey.generate();
      const bob = PrivateKey.generate();
      const s1 = sign(alice, message);
      const resigningKey = generateResigningKey(alice.getPublicKeyG2(), bob.getScalar());
      const s2 = resign(resigningKey, s1, message, alice.getPublicKeyG1());

      expect(verifyL1(alice.getPublicKeyG1(), s1, message)).toBeTruthy();
      expect(verifyL2(bob.getPublicKeyG1(), s2, message)).toBeTruthy();
    }
  });
});
