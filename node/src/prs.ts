import { randomBytes } from 'crypto';
import { bls12_381 } from '@noble/curves/bls12-381';
import { G1Decode, G1Encode, G2Decode, G2Encode } from './curve';
import { G1Point, G2Point, PrivateKey } from './key';

const G1_SIZE = 49;
const G2_SIZE = 97;
const G2_HASH_DST = 'PRS_LV_BLS12381G2_XMD:SHA-256_SSWU_RO_V1_';

function hashToG2(message: Uint8Array): G2Point {
  return bls12_381.G2.hashToCurve(message, { DST: G2_HASH_DST }) as unknown as G2Point;
}

function randomScalar(): bigint {
  return bls12_381.G1.normPrivateKeyToScalar(randomBytes(32));
}

export class Signature1 {
  public readonly r: G2Point;
  public readonly s: Uint8Array;

  constructor(r: G2Point, s: Uint8Array = new Uint8Array()) {
    this.r = r;
    this.s = s;
  }

  public encode(): Uint8Array {
    return Buffer.concat([G2Encode(this.r), this.s]);
  }

  static decode(input: Uint8Array): Signature1 {
    const r = input.slice(0, G2_SIZE);
    const s = input.slice(G2_SIZE);
    return new Signature1(G2Decode(r), s);
  }
}

export class Signature2 {
  public readonly s0: G2Point;
  public readonly s1: G1Point;
  public readonly s2: G2Point;

  constructor(s0: G2Point, s1: G1Point, s2: G2Point) {
    this.s0 = s0;
    this.s1 = s1;
    this.s2 = s2;
  }

  public encode(): Uint8Array {
    return Buffer.concat([G2Encode(this.s0), G1Encode(this.s1), G2Encode(this.s2)]);
  }

  static decode(input: Uint8Array): Signature2 {
    const s0 = input.slice(0, G2_SIZE);
    const s1 = input.slice(G2_SIZE, G2_SIZE + G1_SIZE);
    const s2 = input.slice(G2_SIZE + G1_SIZE);
    return new Signature2(G2Decode(s0), G1Decode(s1), G2Decode(s2));
  }
}

export function generateResigningKey(signerW2: G2Point, reSignerS: bigint | PrivateKey): G2Point {
  const scalar = typeof reSignerS === 'bigint' ? reSignerS : reSignerS.getScalar();
  return signerW2.multiply(bls12_381.Fr.inv(scalar));
}

export function sign(privateKey: PrivateKey, message: Uint8Array): Signature1 {
  const sigma = hashToG2(message).multiply(privateKey.getScalar());
  return new Signature1(sigma);
}

export function verifyL1(publicKey: G1Point, signature: Signature1, message: Uint8Array): boolean {
  const left = bls12_381.pairing(bls12_381.G1.ProjectivePoint.BASE, signature.r, true);
  const right = bls12_381.pairing(publicKey, hashToG2(message), true);
  return bls12_381.Fp12.eql(left, right);
}

export function resign(
  resigningKey: G2Point,
  signature: Signature1,
  message: Uint8Array,
  signerW1: G1Point,
): Signature2 {
  if (!verifyL1(signerW1, signature, message)) {
    throw new Error('invalid signature');
  }

  const t = randomScalar();
  return new Signature2(
    signature.r.multiply(t),
    signerW1.multiply(t),
    resigningKey.multiply(t),
  );
}

export function verifyL2(publicKey: G1Point, signature: Signature2, message: Uint8Array): boolean {
  const hashed = hashToG2(message);

  const firstLeft = bls12_381.pairing(bls12_381.G1.ProjectivePoint.BASE, signature.s0, true);
  const firstRight = bls12_381.pairing(signature.s1, hashed, true);
  if (!bls12_381.Fp12.eql(firstLeft, firstRight)) {
    return false;
  }

  const secondLeft = bls12_381.pairing(publicKey, signature.s2, true);
  const secondRight = bls12_381.pairing(signature.s1, bls12_381.G2.ProjectivePoint.BASE, true);
  return bls12_381.Fp12.eql(secondLeft, secondRight);
}

export const generateResignKey = generateResigningKey;
export const firstSign = sign;
export const reSign = resign;
export const firstVerify = verifyL1;
export const verify = verifyL2;
