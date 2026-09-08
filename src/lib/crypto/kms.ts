import {
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign as nodeSign,
} from "node:crypto";
import { mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";

import { env } from "@/lib/env";

import {
  decryptFromString,
  encryptToString,
  generateKey,
  KEY_BYTES,
} from "./symmetric";

/**
 * Key management: the boundary between "we hold key material" and "someone
 * else does".
 *
 * Every other module in `lib/crypto` obtains keys through this interface and
 * never touches the master key. That indirection is the whole point — swapping
 * `LocalKmsProvider` for AWS KMS, GCP KMS or a PKCS#11 HSM is a one-line change
 * in `getKms()`, with **zero changes at any call site**, because the operations
 * below are exactly the ones a real KMS exposes:
 *
 *   - `generateDataKey` mirrors AWS KMS GenerateDataKey: it hands back a
 *     plaintext key for immediate use plus a wrapped copy to store.
 *   - `wrap`/`unwrap` mirror Encrypt/Decrypt, and are for *small* secrets only.
 *   - `sign`/`getPublicKey` mirror Sign/GetPublicKey: the private key never
 *     leaves the provider, which is what makes an HSM meaningful.
 *
 * Note what is absent: there is no `getPrivateKey`. A caller cannot extract
 * signing key material even in development, so no call site can grow a
 * dependency on it that an HSM would later break.
 */

/** `kms://<provider>/keys/<id>` — an identifier, never key material. */
export type KeyRef = string;

export interface DataKey {
  /** Live key, for immediate use. Never persist this. */
  plaintext: Buffer;
  /** Wrapped under the master key. This is what goes in the database. */
  wrapped: string;
}

export interface KmsProvider {
  readonly name: string;

  /** A fresh 256-bit data key, both live and wrapped. */
  generateDataKey(): Promise<DataKey>;

  /**
   * Wraps a *small* secret (a data key, a private key). Large payloads belong
   * in envelope encryption — a real KMS caps request sizes at ~4 KB, and this
   * interface deliberately reflects that limit rather than hiding it.
   */
  wrap(blob: Buffer | string): Promise<string>;

  unwrap(wrapped: string): Promise<Buffer>;

  /** Creates an Ed25519 signing key and returns its reference. */
  generateSigningKey(): Promise<KeyRef>;

  /** Signs with the referenced private key, which never leaves the provider. */
  sign(keyRef: KeyRef, data: Buffer): Promise<Buffer>;

  /** The public half, as SPKI PEM. Safe to publish. */
  getPublicKey(keyRef: KeyRef): Promise<string>;
}

export class KmsError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "KmsError";
  }
}

/**
 * A real KMS rejects oversized payloads rather than silently succeeding. We
 * enforce the same ceiling locally so that a caller who should be using
 * envelope encryption finds out in development, not in production.
 */
const MAX_WRAP_BYTES = 4096;

interface StoredKey {
  /** Ed25519 private key (PKCS#8 DER, base64), wrapped under the master key. */
  wrappedPrivateKey: string;
  /** SPKI PEM. Public by definition. */
  publicKey: string;
  createdAt: string;
}

type Keystore = Record<KeyRef, StoredKey>;

/**
 * Development KMS, backed by the `KMS_MASTER_KEY` env var.
 *
 * This provider *owns* that key: it is read here and nowhere else in the
 * codebase, so there is exactly one wrapping key in the system.
 *
 * Signing keys live in a JSON keystore on disk, and are stored **only in
 * wrapped form** — the file is useless without the master key, mirroring the
 * separation a real KMS enforces in hardware.
 */
export interface LocalKmsOptions {
  /** Defaults to `KMS_KEYSTORE_PATH`. */
  keystorePath?: string;
  /**
   * Overrides the master key from the environment.
   *
   * The rotation seam: re-wrapping under a new master key means holding both
   * at once, which is impossible if the key can only come from a single env
   * var read at boot. Tests use it for the same reason.
   */
  masterKey?: Buffer;
}

export class LocalKmsProvider implements KmsProvider {
  readonly name = "local-dev";

  // ECMAScript private fields (`#`), not TypeScript `private`.
  //
  // TypeScript's `private` is erased at compile time, so `(kms as any).masterKey()`
  // would hand back the raw wrapping key at runtime. `#` names are enforced by the
  // engine: they are absent from the prototype, invisible to `Object.keys`,
  // `getOwnPropertyNames` and `JSON.stringify`, and unreachable through any cast.
  //
  // This is defence in depth rather than a fix for an exploit — code already
  // inside the process can read `process.env.KMS_MASTER_KEY` regardless — but it
  // keeps the local provider's surface honest about what a KMS-backed provider
  // would actually expose.
  readonly #keystorePath: string;
  readonly #masterKeyOverride: Buffer | undefined;
  #cache: Keystore | null = null;

  constructor(options: LocalKmsOptions = {}) {
    this.#keystorePath = resolve(
      process.cwd(),
      options.keystorePath ?? env.KMS_KEYSTORE_PATH,
    );
    this.#masterKeyOverride = options.masterKey;
  }

  /**
   * The single point in the entire codebase that reads the master key.
   *
   * `env` is parsed and validated once at boot, so the value is fixed for the
   * process lifetime — mutating `process.env` later has no effect, which is
   * the intended behaviour. Use `masterKey` in the constructor to work with a
   * different key.
   */
  #masterKey(): Buffer {
    const key =
      this.#masterKeyOverride ?? Buffer.from(env.KMS_MASTER_KEY, "base64");

    if (key.length !== KEY_BYTES) {
      throw new KmsError("Master key must be exactly 32 bytes");
    }
    return key;
  }

  async generateDataKey(): Promise<DataKey> {
    const plaintext = generateKey();
    return { plaintext, wrapped: await this.wrap(plaintext) };
  }

  async wrap(blob: Buffer | string): Promise<string> {
    const bytes = typeof blob === "string" ? Buffer.from(blob, "utf8") : blob;

    if (bytes.length > MAX_WRAP_BYTES) {
      throw new KmsError(
        `wrap() accepts at most ${MAX_WRAP_BYTES} bytes; use envelope encryption for records`,
      );
    }

    return encryptToString(this.#masterKey(), bytes);
  }

  async unwrap(wrapped: string): Promise<Buffer> {
    return decryptFromString(this.#masterKey(), wrapped);
  }

  async generateSigningKey(): Promise<KeyRef> {
    const { privateKey, publicKey } = generateKeyPairSync("ed25519");

    const privateDer = privateKey.export({ format: "der", type: "pkcs8" });
    const publicPem = publicKey
      .export({ format: "pem", type: "spki" })
      .toString();

    const keyRef = `kms://${this.name}/keys/${crypto.randomUUID()}`;

    const keystore = this.#readKeystore();
    keystore[keyRef] = {
      wrappedPrivateKey: await this.wrap(privateDer),
      publicKey: publicPem,
      createdAt: new Date().toISOString(),
    };
    this.#writeKeystore(keystore);

    return keyRef;
  }

  async sign(keyRef: KeyRef, data: Buffer): Promise<Buffer> {
    const stored = this.#requireKey(keyRef);
    const privateDer = await this.unwrap(stored.wrappedPrivateKey);

    const privateKey = createPrivateKey({
      key: privateDer,
      format: "der",
      type: "pkcs8",
    });

    // Ed25519 takes `null` as the digest algorithm: the scheme hashes
    // internally (SHA-512) and is not parameterised on an outer digest.
    return nodeSign(null, data, privateKey);
  }

  async getPublicKey(keyRef: KeyRef): Promise<string> {
    return this.#requireKey(keyRef).publicKey;
  }

  #requireKey(keyRef: KeyRef): StoredKey {
    const stored = this.#readKeystore()[keyRef];
    if (!stored) {
      throw new KmsError(`Unknown key reference: ${keyRef}`);
    }
    return stored;
  }

  #readKeystore(): Keystore {
    if (this.#cache) return this.#cache;

    try {
      const parsed: unknown = JSON.parse(
        readFileSync(this.#keystorePath, "utf8"),
      );
      this.#cache =
        typeof parsed === "object" && parsed !== null ? (parsed as Keystore) : {};
    } catch {
      // A missing or unreadable keystore simply means no keys yet.
      this.#cache = {};
    }

    return this.#cache;
  }

  #writeKeystore(keystore: Keystore): void {
    mkdirSync(dirname(this.#keystorePath), { recursive: true });

    // Write-then-rename, so a crash mid-write cannot truncate the keystore and
    // strand every wrapped signing key in it.
    const temporaryPath = `${this.#keystorePath}.${process.pid}.tmp`;
    writeFileSync(temporaryPath, JSON.stringify(keystore, null, 2), {
      mode: 0o600,
    });
    renameSync(temporaryPath, this.#keystorePath);

    this.#cache = keystore;
  }
}

/**
 * Verifies a signature against an SPKI PEM public key.
 *
 * Lives outside `KmsProvider` on purpose: verification needs only public
 * material, so it must not require KMS access. Auditors, downstream services
 * and clients can all verify without any privileged relationship.
 */
export function publicKeyFromPem(pem: string) {
  return createPublicKey({ key: pem, format: "pem", type: "spki" });
}

let instance: KmsProvider | null = null;

/**
 * The process-wide provider.
 *
 * Production swaps the constructor here — e.g. `new AwsKmsProvider(...)` —
 * and nothing else in the codebase changes.
 */
export function getKms(): KmsProvider {
  instance ??= new LocalKmsProvider();
  return instance;
}

/** Test seam for injecting a provider. */
export function setKms(provider: KmsProvider | null): void {
  instance = provider;
}
