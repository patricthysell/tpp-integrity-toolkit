import { createReadStream } from "fs";
import { readFile, writeFile } from "fs/promises";
import { resolve } from "path";
import { createHash, sign, verify } from "crypto";

export interface SignOptions {
  /** Optional override for where to place the signature file. */
  signaturePath?: string;
  /** Encoding used to persist the detached signature. */
  signatureEncoding?: BufferEncoding;
}

export interface VerifyOptions {
  signaturePath?: string;
  signatureEncoding?: BufferEncoding;
}

const DEFAULT_SIGNATURE_ENCODING: BufferEncoding = "base64";
const DEFAULT_SIGNATURE_SUFFIX = ".sig";

function resolveSignaturePath(filePath: string, override?: string): string {
  if (override) {
    return resolve(override);
  }

  return `${resolve(filePath)}${DEFAULT_SIGNATURE_SUFFIX}`;
}

async function hashFileSha512(filePath: string): Promise<Buffer> {
  const hash = createHash("sha512");
  const stream = createReadStream(filePath);

  for await (const chunk of stream) {
    hash.update(chunk as Buffer);
  }

  return hash.digest();
}

export async function signFile(
  filePath: string,
  privateKeyPem: string,
  options: SignOptions = {}
): Promise<string> {
  const signaturePath = resolveSignaturePath(filePath, options.signaturePath);
  const signatureEncoding = options.signatureEncoding ?? DEFAULT_SIGNATURE_ENCODING;
  const digest = await hashFileSha512(filePath);
  const signatureBuffer = sign(null, digest, privateKeyPem);
  const signaturePayload = signatureBuffer.toString(signatureEncoding);

  await writeFile(signaturePath, signaturePayload, {
    encoding: "utf8"
  });

  return signaturePath;
}

export async function verifyFile(
  filePath: string,
  publicKeyPem: string,
  options: VerifyOptions = {}
): Promise<boolean> {
  const signaturePath = resolveSignaturePath(filePath, options.signaturePath);
  const signatureEncoding = options.signatureEncoding ?? DEFAULT_SIGNATURE_ENCODING;
  const signaturePayload = await readFile(signaturePath, { encoding: "utf8" });
  const signatureBuffer = Buffer.from(signaturePayload.trim(), signatureEncoding);
  const digest = await hashFileSha512(filePath);
  return verify(null, digest, publicKeyPem, signatureBuffer);
}
