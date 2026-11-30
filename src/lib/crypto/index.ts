/**
 * The single canonical cryptography library.
 *
 * Nothing outside this directory should import `node:crypto` for application
 * cryptography, or hold a wrapping key. One master key, one AES-GCM
 * implementation, one signature scheme.
 *
 * Node-only — the Edge middleware must not import any of it.
 *
 * Picking a module:
 *
 *   small secret (TOTP seed, API token)  -> kms.wrap / kms.unwrap
 *   large record (chart, attachment)     -> envelope.encryptRecord
 *   integrity of structured data         -> hash.hashObject
 *   Merkle leaf / interior node          -> hash.merkleLeafHash / merkleNodeHash
 *   authenticity / tamper-evidence       -> signing.signObject
 */

export {
  decrypt,
  DecryptionError,
  decryptFromString,
  deserialize,
  encrypt,
  encryptToString,
  generateKey,
  serialize,
  AUTH_TAG_BYTES,
  IV_BYTES,
  KEY_BYTES,
  SERIALIZED_VERSION,
  type SymmetricCiphertext,
} from "./symmetric";

export {
  getKms,
  KmsError,
  LocalKmsProvider,
  publicKeyFromPem,
  setKms,
  type DataKey,
  type KeyRef,
  type KmsProvider,
} from "./kms";

export {
  decryptJson,
  decryptRecord,
  encryptJson,
  encryptRecord,
  rewrapRecord,
  type EncryptedRecord,
  type EncryptOptions,
} from "./envelope";

export {
  canonicalize,
  equalDigests,
  hashObject,
  hashObjectHex,
  merkleLeafHash,
  merkleNodeHash,
  MERKLE_LEAF_PREFIX,
  MERKLE_NODE_PREFIX,
  sha256,
  sha256Hex,
  SHA256_BYTES,
} from "./hash";

export {
  sign,
  signObject,
  verify,
  verifyObject,
  SIGNATURE_BYTES,
  type Signature,
} from "./signing";
