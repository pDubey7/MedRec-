import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { generate, generateSecret } from "otplib";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { getKms, LocalKmsProvider, setKms } from "@/lib/crypto";
import { encryptToString } from "@/lib/crypto/symmetric";

import { createEnrolmentChallenge, isWellFormedTotpToken, verifyTotp } from "./mfa";

/**
 * The MFA seed path after its move onto lib/crypto.
 *
 * The important property is backward compatibility: `User.mfaSecret` rows
 * written by the old ad-hoc `secret-box` module must still decrypt, because we
 * chose format preservation over a data migration.
 */

const MASTER_KEY = Buffer.alloc(32, 0x2b);

beforeAll(() => {
  setKms(
    new LocalKmsProvider({
      keystorePath: join(
        mkdtempSync(join(tmpdir(), "medrec-mfa-")),
        "keystore.json",
      ),
      masterKey: MASTER_KEY,
    }),
  );
});

afterAll(() => {
  setKms(null);
});

function currentToken(secret: string): Promise<string> {
  return generate({ strategy: "totp", secret, period: 30 });
}

describe("mfa: enrolment", () => {
  it("returns a seed, an otpauth URL and a QR code", async () => {
    const challenge = await createEnrolmentChallenge("doctor@medrec.local");

    expect(challenge.secret).toMatch(/^[A-Z2-7]+$/);
    expect(challenge.otpauthUrl).toContain("otpauth://totp/");
    expect(challenge.otpauthUrl).toContain(
      encodeURIComponent("doctor@medrec.local"),
    );
    expect(challenge.qrCodeDataUrl.startsWith("data:image/png;base64,")).toBe(
      true,
    );
  });

  it("stores the seed as ciphertext, never plaintext", async () => {
    const challenge = await createEnrolmentChallenge("doctor@medrec.local");

    expect(challenge.sealedSecret).not.toContain(challenge.secret);
    expect(challenge.sealedSecret.startsWith("v1.")).toBe(true);
  });

  it("keeps the v1.<iv>.<tag>.<ct> column format", async () => {
    const { sealedSecret } = await createEnrolmentChallenge("a@b.local");
    const segments = sealedSecret.split(".");

    expect(segments).toHaveLength(4);
    expect(segments[0]).toBe("v1");
    expect(Buffer.from(segments[1]!, "base64")).toHaveLength(12);
    expect(Buffer.from(segments[2]!, "base64")).toHaveLength(16);
  });

  it("issues a distinct seed per enrolment", async () => {
    const first = await createEnrolmentChallenge("a@b.local");
    const second = await createEnrolmentChallenge("a@b.local");

    expect(first.secret).not.toBe(second.secret);
  });
});

describe("mfa: round trip through the KMS", () => {
  it("verifies a live code against the wrapped seed", async () => {
    const challenge = await createEnrolmentChallenge("doctor@medrec.local");
    const token = await currentToken(challenge.secret);

    const result = await verifyTotp({
      sealedSecret: challenge.sealedSecret,
      token,
    });

    expect(result.valid).toBe(true);
    expect(typeof result.timeStep).toBe("number");
  });

  it("unwraps to exactly the seed that was enrolled", async () => {
    const challenge = await createEnrolmentChallenge("doctor@medrec.local");
    const unwrapped = await getKms().unwrap(challenge.sealedSecret);

    expect(unwrapped.toString("utf8")).toBe(challenge.secret);
  });

  it("rejects a wrong code", async () => {
    const challenge = await createEnrolmentChallenge("doctor@medrec.local");

    const result = await verifyTotp({
      sealedSecret: challenge.sealedSecret,
      token: "000000",
    });
    expect(result.valid).toBe(false);
  });

  it("rejects a replayed time step", async () => {
    const challenge = await createEnrolmentChallenge("doctor@medrec.local");
    const token = await currentToken(challenge.secret);

    const first = await verifyTotp({
      sealedSecret: challenge.sealedSecret,
      token,
    });
    expect(first.valid).toBe(true);

    const replay = await verifyTotp({
      sealedSecret: challenge.sealedSecret,
      token,
      lastAcceptedTimeStep: first.timeStep!,
    });
    expect(replay.valid).toBe(false);
  });
});

describe("mfa: backward compatibility with pre-refactor rows", () => {
  it("decrypts a secret written by the old secret-box format", async () => {
    // A 20-byte base32 seed, the shape the old module actually produced.
    // (RFC 6238's JBSWY3DPEHPK3PXP decodes to 10 bytes, below otplib 13's
    // enforced 16-byte floor.)
    const legacySeed = generateSecret();

    // Byte-for-byte what the old `seal()` produced: AES-256-GCM under the
    // master key, serialised as v1.<iv>.<tag>.<ct>, with no AAD.
    const legacyColumnValue = encryptToString(MASTER_KEY, legacySeed);

    expect((await getKms().unwrap(legacyColumnValue)).toString("utf8")).toBe(
      legacySeed,
    );

    const token = await currentToken(legacySeed);
    const result = await verifyTotp({
      sealedSecret: legacyColumnValue,
      token,
    });

    expect(result.valid).toBe(true);
  });

  it("treats a tampered stored secret as a failed verification, not a crash", async () => {
    const challenge = await createEnrolmentChallenge("doctor@medrec.local");
    const [version, iv, tag, ct] = challenge.sealedSecret.split(".");

    const flipped = Buffer.from(ct!, "base64");
    flipped[0] = (flipped[0] ?? 0) ^ 0x01;

    const result = await verifyTotp({
      sealedSecret: `${version}.${iv}.${tag}.${flipped.toString("base64")}`,
      token: await currentToken(challenge.secret),
    });

    expect(result.valid).toBe(false);
  });

  it("treats an unopenable secret as a failed verification", async () => {
    const result = await verifyTotp({
      sealedSecret: "not-a-ciphertext",
      token: "123456",
    });

    expect(result.valid).toBe(false);
  });
});

describe("mfa: token shape", () => {
  it.each(["123456", "000000"])("accepts %s", (token) => {
    expect(isWellFormedTotpToken(token)).toBe(true);
  });

  it.each(["12345", "1234567", "12345a", "", " 123456"])(
    "rejects %s",
    (token) => {
      expect(isWellFormedTotpToken(token)).toBe(false);
    },
  );
});
