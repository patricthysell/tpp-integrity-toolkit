import { createReadStream } from "fs";
import { readFile, writeFile } from "fs/promises";
import { resolve } from "path";
import { createSign, createVerify } from "crypto";

export interface SignOptions {
  /** Optional override for where to place the signature file. */
  signaturePath?: string;
  /** Hash algorithm to use with RSA. Defaults to RSA-SHA256. */
  hashAlgorithm?: string;
  /** Encoding used to persist the detached signature. */
  signatureEncoding?: BufferEncoding;
}

export interface VerifyOptions {
  signaturePath?: string;
  hashAlgorithm?: string;
  signatureEncoding?: BufferEncoding;
}

const DEFAULT_HASH_ALGORITHM = "RSA-SHA256";
const DEFAULT_SIGNATURE_ENCODING: BufferEncoding = "base64";
const DEFAULT_SIGNATURE_SUFFIX = ".sig";

function resolveSignaturePath(filePath: string, override?: string): string {
  if (override) {
    return resolve(override);
  }

  return `${resolve(filePath)}${DEFAULT_SIGNATURE_SUFFIX}`;
}

async function streamIntoUpdater(
  filePath: string,
  update: (chunk: Buffer) => void
): Promise<void> {
  const stream = createReadStream(filePath);

  for await (const chunk of stream) {
    update(chunk as Buffer);
  }
}

export async function signFile(
  filePath: string,
  privateKeyPem: string,
  options: SignOptions = {}
): Promise<string> {
  const signaturePath = resolveSignaturePath(filePath, options.signaturePath);
  const hashAlgorithm = options.hashAlgorithm ?? DEFAULT_HASH_ALGORITHM;
  const signatureEncoding = options.signatureEncoding ?? DEFAULT_SIGNATURE_ENCODING;

  const signer = createSign(hashAlgorithm);

  await streamIntoUpdater(filePath, chunk => signer.update(chunk));

  const signatureBuffer = signer.sign(privateKeyPem);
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
  const hashAlgorithm = options.hashAlgorithm ?? DEFAULT_HASH_ALGORITHM;
  const signatureEncoding = options.signatureEncoding ?? DEFAULT_SIGNATURE_ENCODING;

  const verifier = createVerify(hashAlgorithm);

  await streamIntoUpdater(filePath, chunk => verifier.update(chunk));

  const signaturePayload = await readFile(signaturePath, { encoding: "utf8" });
  const signatureBuffer = Buffer.from(signaturePayload.trim(), signatureEncoding);

  return verifier.verify(publicKeyPem, signatureBuffer);
}
