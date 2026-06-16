import { ristretto255, ristretto255_hasher } from "@noble/curves/ed25519.js";
import { extract, expand } from "@noble/hashes/hkdf.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha512 } from "@noble/hashes/sha2.js";
import { randomBytes } from "@noble/hashes/utils.js";

const L = 2n ** 252n + 27742317777372353535851937790883648493n;
const Rp = ristretto255.Point;

const NN = 32;
const NH = 64;
const NSEED = 32;

const enc = new TextEncoder();

function concat(...arrays: Uint8Array[]): Uint8Array {
  const total = arrays.reduce((s, a) => s + a.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) { out.set(a, offset); offset += a.length; }
  return out;
}

function u16be(n: number): Uint8Array {
  return new Uint8Array([(n >> 8) & 0xff, n & 0xff]);
}

// HKDF-Extract(salt, ikm) -> prk
function hkdfExtract(salt: Uint8Array, ikm: Uint8Array): Uint8Array {
  return extract(sha512, ikm, salt);
}

// HKDF-Expand(prk, info, len) -> okm
function hkdfExpand(prk: Uint8Array, info: Uint8Array, len: number): Uint8Array {
  return expand(sha512, prk, info, len);
}

function hashFn(msg: Uint8Array): Uint8Array { return sha512(msg); }
function macFn(key: Uint8Array, msg: Uint8Array): Uint8Array { return hmac(sha512, key, msg); }

function timingSafeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

// Rust Scalar::from_bytes_mod_order_wide — 64 bytes, little-endian
function scalarFromBytes64LE(bytes: Uint8Array): bigint {
  let n = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(bytes[i]);
  return n % L;
}

function modpow(b: bigint, e: bigint, m: bigint): bigint {
  let r = 1n; b = b % m;
  while (e > 0n) { if (e & 1n) r = r * b % m; e >>= 1n; b = b * b % m; }
  return r;
}

function scalarInvert(n: bigint): bigint { return modpow(((n % L) + L) % L, L - 2n, L); }

// Mirrors utils.rs::derive_dh_keypair
function deriveDhKeypair(seed: Uint8Array): { sk: bigint; pk: Uint8Array } {
  const prk = hkdfExtract(enc.encode("OPAQUE-DeriveKeyPair"), seed);
  const expanded = hkdfExpand(prk, enc.encode("OPAQUE-DeriveKeyPair"), 64);
  const sk = scalarFromBytes64LE(expanded);
  const pk = Rp.BASE.multiply(sk).toBytes();
  return { sk, pk };
}

// Mirrors utils.rs::oprf_blind
function oprfBlind(password: Uint8Array): { blind: bigint; blinded: Uint8Array } {
  const hashed = hashFn(password);
  const point = ristretto255_hasher.hashToCurve(hashed);
  const blind = scalarFromBytes64LE(randomBytes(64));
  const blinded = point.multiply(blind).toBytes();
  return { blind, blinded };
}

// Mirrors utils.rs::oprf_finalize
function oprfFinalize(evaluated: Uint8Array, blind: bigint): Uint8Array {
  const point = Rp.fromBytes(evaluated);
  const unblinded = point.multiply(scalarInvert(blind)).toBytes();
  return hashFn(unblinded);
}

// Mirrors utils.rs::randomized_password (stretch = identity)
function randomizedPassword(oprfOutput: Uint8Array): Uint8Array {
  return hkdfExtract(new Uint8Array(0), concat(oprfOutput, oprfOutput));
}

function envelopeMacMsg(nonce: Uint8Array, serverPk: Uint8Array, serverIdentity: Uint8Array, clientIdentity: Uint8Array): Uint8Array {
  return concat(nonce, serverPk, u16be(serverIdentity.length), serverIdentity, u16be(clientIdentity.length), clientIdentity);
}

function buildPreamble(
  clientIdentity: Uint8Array,
  blindedElement: Uint8Array, clientNonce: Uint8Array, clientEphemeralPk: Uint8Array,
  serverIdentity: Uint8Array,
  evaluatedElement: Uint8Array, envelopeNonce: Uint8Array, envelopeAuthTag: Uint8Array,
  serverNonce: Uint8Array, serverEphemeralPk: Uint8Array
): Uint8Array {
  const ctx = new Uint8Array(0);
  return concat(
    enc.encode("OPAQUEv1-"),
    u16be(ctx.length), ctx,
    u16be(clientIdentity.length), clientIdentity,
    blindedElement, clientNonce, clientEphemeralPk,
    u16be(serverIdentity.length), serverIdentity,
    evaluatedElement, envelopeNonce, envelopeAuthTag,
    serverNonce, serverEphemeralPk
  );
}

// Mirrors utils.rs::derive_keys
function deriveKeys(ikm: Uint8Array, preamble: Uint8Array): { km2: Uint8Array; km3: Uint8Array; sessionKey: Uint8Array } {
  const prk = hkdfExtract(new Uint8Array(0), ikm);
  const preambleHash = hashFn(preamble);

  function deriveSecret(label: string, context: Uint8Array): Uint8Array {
    return hkdfExpand(prk, concat(enc.encode(label), context), NH);
  }

  const handshakeSecret = deriveSecret("HandshakeSecret", preambleHash);
  const sessionKey = deriveSecret("SessionKey", preambleHash);
  const km2 = hkdfExpand(handshakeSecret, enc.encode("ServerMAC"), NH);
  const km3 = hkdfExpand(handshakeSecret, enc.encode("ClientMAC"), NH);
  return { km2, km3, sessionKey };
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

export interface RegistrationStartResult {
  blind: bigint;
  blindedElement: Uint8Array;
}

export function registrationStart(password: string): RegistrationStartResult {
  const { blind, blinded } = oprfBlind(enc.encode(password));
  return { blind, blindedElement: blinded };
}

export interface RegistrationRecord {
  clientPublicKey: Uint8Array;
  maskingKey: Uint8Array;
  envelopeNonce: Uint8Array;
  envelopeAuthTag: Uint8Array;
}

export function registrationFinish(
  blind: bigint,
  evaluatedElement: Uint8Array,
  serverPublicKey: Uint8Array,
  serverIdentity: string,
  clientIdentity: string
): { record: RegistrationRecord; exportKey: Uint8Array } {
  const oprfOutput = oprfFinalize(evaluatedElement, blind);
  const randPwd = randomizedPassword(oprfOutput);
  const nonce = randomBytes(NN);

  const maskingKey = hkdfExpand(randPwd, enc.encode("MaskingKey"), NH);
  const authKey = hkdfExpand(randPwd, concat(nonce, enc.encode("AuthKey")), NH);
  const exportKey = hkdfExpand(randPwd, concat(nonce, enc.encode("ExportKey")), NH);
  const pkSeed = hkdfExpand(randPwd, concat(nonce, enc.encode("PrivateKey")), NSEED);

  const { pk: clientPk } = deriveDhKeypair(pkSeed);
  const macMsg = envelopeMacMsg(nonce, serverPublicKey, enc.encode(serverIdentity), enc.encode(clientIdentity));
  const authTag = macFn(authKey, macMsg);

  return { record: { clientPublicKey: clientPk, maskingKey, envelopeNonce: nonce, envelopeAuthTag: authTag }, exportKey };
}

export interface LoginStartResult {
  blind: bigint;
  clientEphemeralSk: bigint;
  ke1: { blindedElement: Uint8Array; clientNonce: Uint8Array; clientEphemeralPk: Uint8Array };
}

export function loginStart(password: string): LoginStartResult {
  const { blind, blinded } = oprfBlind(enc.encode(password));
  const clientNonce = randomBytes(NN);
  const { sk: clientEphemeralSk, pk: clientEphemeralPk } = deriveDhKeypair(randomBytes(NSEED));
  return { blind, clientEphemeralSk, ke1: { blindedElement: blinded, clientNonce, clientEphemeralPk } };
}

export interface Ke2 {
  evaluatedElement: Uint8Array;
  envelopeNonce: Uint8Array;
  envelopeAuthTag: Uint8Array;
  serverPublicKey: Uint8Array;
  serverNonce: Uint8Array;
  serverEphemeralPk: Uint8Array;
  serverMac: Uint8Array;
}

export function loginFinish(
  state: LoginStartResult,
  ke2: Ke2,
  serverIdentity: string,
  clientIdentity: string
): { clientMac: Uint8Array; sessionKey: Uint8Array; exportKey: Uint8Array } {
  const oprfOutput = oprfFinalize(ke2.evaluatedElement, state.blind);
  const randPwd = randomizedPassword(oprfOutput);

  const authKey = hkdfExpand(randPwd, concat(ke2.envelopeNonce, enc.encode("AuthKey")), NH);
  const exportKey = hkdfExpand(randPwd, concat(ke2.envelopeNonce, enc.encode("ExportKey")), NH);
  const pkSeed = hkdfExpand(randPwd, concat(ke2.envelopeNonce, enc.encode("PrivateKey")), NSEED);
  const { sk: clientSk } = deriveDhKeypair(pkSeed);

  const macMsg = envelopeMacMsg(ke2.envelopeNonce, ke2.serverPublicKey, enc.encode(serverIdentity), enc.encode(clientIdentity));
  const expectedTag = macFn(authKey, macMsg);
  if (!timingSafeEqual(ke2.envelopeAuthTag, expectedTag)) {
    throw new Error("envelope auth tag mismatch — wrong password");
  }

  const serverEphPk = Rp.fromBytes(ke2.serverEphemeralPk);
  const serverStatPk = Rp.fromBytes(ke2.serverPublicKey);

  const dh1 = serverEphPk.multiply(state.clientEphemeralSk).toBytes();
  const dh2 = serverStatPk.multiply(state.clientEphemeralSk).toBytes();
  const dh3 = serverEphPk.multiply(clientSk).toBytes();
  const ikm = concat(dh1, dh2, dh3);

  const preamble = buildPreamble(
    enc.encode(clientIdentity),
    state.ke1.blindedElement, state.ke1.clientNonce, state.ke1.clientEphemeralPk,
    enc.encode(serverIdentity),
    ke2.evaluatedElement, ke2.envelopeNonce, ke2.envelopeAuthTag,
    ke2.serverNonce, ke2.serverEphemeralPk
  );

  const { km2, km3, sessionKey } = deriveKeys(ikm, preamble);

  const expectedServerMac = macFn(km2, hashFn(preamble));
  if (!timingSafeEqual(ke2.serverMac, expectedServerMac)) {
    throw new Error("server MAC verification failed — possible MITM");
  }

  const clientMac = macFn(km3, hashFn(concat(preamble, expectedServerMac)));
  return { clientMac, sessionKey, exportKey };
}

export function toBase64(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64");
}

export function fromBase64(s: string): Uint8Array {
  return new Uint8Array(Buffer.from(s, "base64"));
}
