import { existsSync, readFileSync, statSync } from "node:fs";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { beforeEach, describe, expect, it } from "vitest";

import { DecryptionError } from "./symmetric";
import { getKms, KmsError, LocalKmsProvider, setKms } from "./kms";

function freshProvider(masterKey?: Buffer): LocalKmsProvider {
  const directory = mkdtempSync(join(tmpdir(), "medrec-kms-test-"));
  return new LocalKmsProvider({
    keystorePath: join(directory, "keystore.json"),
    ...(masterKey ? { masterKey } : {}),
  });
}

let kms: LocalKmsProvider;

beforeEach(() => {
  kms = freshProvider();
});

describe("kms: data keys", () => {
  it("returns a live 32-byte key and a wrapped copy", async () => {
    const dataKey = await kms.generateDataKey();

    expect(dataKey.plaintext).toHaveLength(32);
    expect(dataKey.wrapped.startsWith("v1.")).toBe(true);
  });

  it("unwraps back to the same key bytes", async () => {
    const dataKey = await kms.generateDataKey();
    expect(await kms.unwrap(dataKey.wrapped)).toEqual(dataKey.plaintext);
  });

  it("never repeats a data key", async () => {
    const keys = await Promise.all(
      Array.from({ length: 20 }, () => kms.generateDataKey()),
    );
    const distinct = new Set(keys.map((key) => key.plaintext.toString("hex")));

    expect(distinct.size).toBe(20);
  });

  it("does not leak the plaintext key into the wrapped form", async () => {
    const dataKey = await kms.generateDataKey();
    expect(dataKey.wrapped).not.toContain(dataKey.plaintext.toString("base64"));
    expect(dataKey.wrapped).not.toContain(dataKey.plaintext.toString("hex"));
  });
});

describe("kms: wrap / unwrap", () => {
  it("round-trips a string", async () => {
    const wrapped = await kms.wrap("JBSWY3DPEHPK3PXP");
    expect((await kms.unwrap(wrapped)).toString("utf8")).toBe(
      "JBSWY3DPEHPK3PXP",
    );
  });

  it("round-trips binary", async () => {
    const secret = Buffer.from([0x00, 0xff, 0x10, 0x80]);
    expect(await kms.unwrap(await kms.wrap(secret))).toEqual(secret);
  });

  it("emits the v1.<iv>.<tag>.<ct> format the database column expects", async () => {
    const segments = (await kms.wrap("seed")).split(".");

    expect(segments).toHaveLength(4);
    expect(segments[0]).toBe("v1");
    expect(Buffer.from(segments[1]!, "base64")).toHaveLength(12);
    expect(Buffer.from(segments[2]!, "base64")).toHaveLength(16);
  });

  it("produces different ciphertext for the same secret each time", async () => {
    expect(await kms.wrap("same")).not.toBe(await kms.wrap("same"));
  });

  it("rejects a tampered wrapped blob", async () => {
    const wrapped = await kms.wrap("a totp seed");
    const [version, iv, tag, ct] = wrapped.split(".");

    const flipped = Buffer.from(ct!, "base64");
    flipped[0] = (flipped[0] ?? 0) ^ 0x01;

    await expect(
      kms.unwrap(`${version}.${iv}.${tag}.${flipped.toString("base64")}`),
    ).rejects.toThrow(DecryptionError);
  });

  it("rejects a blob wrapped under a different master key", async () => {
    const wrapped = await kms.wrap("a totp seed");
    const otherKms = freshProvider(Buffer.alloc(32, 7));

    await expect(otherKms.unwrap(wrapped)).rejects.toThrow(DecryptionError);
  });

  it("rejects a master key that is not 32 bytes", async () => {
    await expect(freshProvider(Buffer.alloc(16)).wrap("x")).rejects.toThrow(
      KmsError,
    );
  });

  it("refuses oversized payloads, steering callers to envelope encryption", async () => {
    await expect(kms.wrap(Buffer.alloc(4097))).rejects.toThrow(KmsError);
    await expect(kms.wrap(Buffer.alloc(4096))).resolves.toBeTypeOf("string");
  });
});

describe("kms: signing keys", () => {
  it("returns a kms:// reference, not key material", async () => {
    const keyRef = await kms.generateSigningKey();
    expect(keyRef).toMatch(/^kms:\/\/local-dev\/keys\/[0-9a-f-]{36}$/);
  });

  it("issues a distinct reference each time", async () => {
    expect(await kms.generateSigningKey()).not.toBe(
      await kms.generateSigningKey(),
    );
  });

  it("returns an SPKI PEM public key", async () => {
    const publicKey = await kms.getPublicKey(await kms.generateSigningKey());

    expect(publicKey).toContain("-----BEGIN PUBLIC KEY-----");
    expect(publicKey).toContain("-----END PUBLIC KEY-----");
  });

  it("produces a 64-byte Ed25519 signature", async () => {
    const keyRef = await kms.generateSigningKey();
    expect(await kms.sign(keyRef, Buffer.alloc(32, 1))).toHaveLength(64);
  });

  it("signs deterministically, as Ed25519 specifies", async () => {
    const keyRef = await kms.generateSigningKey();
    const digest = Buffer.alloc(32, 9);

    expect(await kms.sign(keyRef, digest)).toEqual(
      await kms.sign(keyRef, digest),
    );
  });

  it("throws on an unknown key reference", async () => {
    await expect(kms.sign("kms://local-dev/keys/nope", Buffer.alloc(32))).rejects.toThrow(
      KmsError,
    );
    await expect(kms.getPublicKey("kms://local-dev/keys/nope")).rejects.toThrow(
      KmsError,
    );
  });

  it("exposes no way to extract private key material", () => {
    // The interface is the security boundary: if this ever grows a
    // getPrivateKey, an HSM-backed provider could not implement it.
    expect("getPrivateKey" in kms).toBe(false);
    expect(
      Object.getOwnPropertyNames(LocalKmsProvider.prototype),
    ).not.toContain("getPrivateKey");
  });
});

describe("kms: keystore on disk", () => {
  it("stores signing keys only in wrapped form", async () => {
    const keystorePath = join(
      mkdtempSync(join(tmpdir(), "medrec-kms-disk-")),
      "keystore.json",
    );
    const provider = new LocalKmsProvider({ keystorePath });
    const keyRef = await provider.generateSigningKey();

    const raw = readFileSync(keystorePath, "utf8");
    const parsed = JSON.parse(raw) as Record<
      string,
      { wrappedPrivateKey: string; publicKey: string }
    >;

    expect(parsed[keyRef]!.wrappedPrivateKey.startsWith("v1.")).toBe(true);
    // A PKCS#8 private key would be visible as a PEM header if unwrapped.
    expect(raw).not.toContain("PRIVATE KEY");
  });

  it("writes the keystore with owner-only permissions", async () => {
    const keystorePath = join(
      mkdtempSync(join(tmpdir(), "medrec-kms-perm-")),
      "keystore.json",
    );
    await new LocalKmsProvider({ keystorePath }).generateSigningKey();

    expect(statSync(keystorePath).mode & 0o077).toBe(0);
  });

  it("persists keys across provider instances", async () => {
    const keystorePath = join(
      mkdtempSync(join(tmpdir(), "medrec-kms-persist-")),
      "keystore.json",
    );

    const keyRef = await new LocalKmsProvider({
      keystorePath,
    }).generateSigningKey();
    const reopened = new LocalKmsProvider({ keystorePath });

    expect(await reopened.getPublicKey(keyRef)).toContain("BEGIN PUBLIC KEY");
  });

  it("leaves no temp file behind after writing", async () => {
    const directory = mkdtempSync(join(tmpdir(), "medrec-kms-tmp-"));
    const keystorePath = join(directory, "keystore.json");
    const provider = new LocalKmsProvider({ keystorePath });

    await provider.generateSigningKey();
    await provider.generateSigningKey();

    expect(existsSync(`${keystorePath}.${process.pid}.tmp`)).toBe(false);
  });

  it("treats a missing keystore as empty rather than crashing", async () => {
    const provider = new LocalKmsProvider({
      keystorePath: join(
        mkdtempSync(join(tmpdir(), "medrec-kms-missing-")),
        "absent.json",
      ),
    });

    await expect(provider.getPublicKey("kms://local-dev/keys/x")).rejects.toThrow(
      KmsError,
    );
  });
});

describe("kms: provider injection", () => {
  it("returns a singleton by default", () => {
    setKms(null);
    expect(getKms()).toBe(getKms());
  });

  it("honours an injected provider, so production can swap in AWS KMS", () => {
    const injected = freshProvider();
    setKms(injected);

    expect(getKms()).toBe(injected);
    setKms(null);
  });
});
