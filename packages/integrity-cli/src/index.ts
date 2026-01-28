#!/usr/bin/env node

import { readFile, writeFile } from "fs/promises";
import { resolve } from "path";
import { generateKeyPairSync } from "crypto";
import yargs, { CommandModule } from "yargs";
import { hideBin } from "yargs/helpers";
import { signFile, verifyFile } from "@tpp/integrity-signing";

type SignArgs = {
  input: string;
  key: string;
  signature?: string;
  algorithm: string;
  encoding: string;
};

type VerifyArgs = {
  input: string;
  key: string;
  signature?: string;
  algorithm: string;
  encoding: string;
};

type KeygenArgs = {
  privateOut: string;
  publicOut: string;
  modulusLength: number;
};

const EXECUTION_ROOT = process.env.INIT_CWD ?? process.cwd();

const signCommand: CommandModule<{}, SignArgs> = {
  command: "sign",
  describe: "Sign a file with a PEM encoded private key",
  builder: commandYargs =>
    commandYargs
      .option("input", {
        type: "string",
        describe: "Path to the file to sign",
        demandOption: true
      })
      .option("key", {
        type: "string",
        describe: "Path to the PEM encoded private key",
        demandOption: true
      })
      .option("signature", {
        type: "string",
        describe: "Optional path for the output signature file"
      })
      .option("algorithm", {
        type: "string",
        describe: "Hash algorithm to use with RSA",
        default: "RSA-SHA256"
      })
      .option("encoding", {
        type: "string",
        describe: "Encoding to persist the signature",
        default: "base64"
      }),
      handler: async argv => {
        const filePath = resolveFromRoot(ensureString(argv.input, "input"));
        const privateKeyPath = resolveFromRoot(ensureString(argv.key, "key"));
        const privateKeyPem = await readFile(privateKeyPath, "utf8");

        const signaturePath = await signFile(filePath, privateKeyPem, {
          signaturePath: typeof argv.signature === "string" ? resolveFromRoot(argv.signature) : undefined,
          hashAlgorithm: typeof argv.algorithm === "string" ? argv.algorithm : undefined,
          signatureEncoding: typeof argv.encoding === "string" ? (argv.encoding as BufferEncoding) : undefined
        });

    console.log(`Signature written to ${signaturePath}`);
  }
};

const verifyCommand: CommandModule<{}, VerifyArgs> = {
  command: "verify",
  describe: "Verify a file using a PEM encoded public key",
  builder: commandYargs =>
    commandYargs
      .option("input", {
        type: "string",
        describe: "Path to the file to validate",
        demandOption: true
      })
      .option("key", {
        type: "string",
        describe: "Path to the PEM encoded public key",
        demandOption: true
      })
      .option("signature", {
        type: "string",
        describe: "Path to the detached signature file"
      })
      .option("algorithm", {
        type: "string",
        describe: "Hash algorithm used when signing",
        default: "RSA-SHA256"
      })
      .option("encoding", {
        type: "string",
        describe: "Encoding the signature file uses",
        default: "base64"
      }),
  handler: async argv => {
        const filePath = resolveFromRoot(ensureString(argv.input, "input"));
        const publicKeyPath = resolveFromRoot(ensureString(argv.key, "key"));
        const publicKeyPem = await readFile(publicKeyPath, "utf8");

        const isValid = await verifyFile(filePath, publicKeyPem, {
          signaturePath: typeof argv.signature === "string" ? resolveFromRoot(argv.signature) : undefined,
          hashAlgorithm: typeof argv.algorithm === "string" ? argv.algorithm : undefined,
          signatureEncoding: typeof argv.encoding === "string" ? (argv.encoding as BufferEncoding) : undefined
        });

    if (isValid) {
      console.log("Signature verified successfully");
    } else {
      console.error("Signature verification failed");
      process.exitCode = 1;
    }
  }
};

const keygenCommand: CommandModule<{}, KeygenArgs> = {
  command: "generate-keys",
  describe: "Generate an RSA key pair for signing and verification",
  builder: commandYargs =>
    commandYargs
      .option("privateOut", {
        alias: ["private-out"],
        type: "string",
        describe: "Destination path for the PEM encoded private key",
        demandOption: true
      })
      .option("publicOut", {
        alias: ["public-out"],
        type: "string",
        describe: "Destination path for the PEM encoded public key",
        demandOption: true
      })
      .option("modulusLength", {
        alias: ["modulus-length"],
        type: "number",
        describe: "RSA modulus length in bits",
        default: 4096
      }),
      handler: async argv => {
        const privateOutPath = resolveFromRoot(ensureString(argv.privateOut, "private-out"));
        const publicOutPath = resolveFromRoot(ensureString(argv.publicOut, "public-out"));
        const modulusLength = typeof argv.modulusLength === "number" ? argv.modulusLength : 4096;

        if (!Number.isInteger(modulusLength) || modulusLength < 2048) {
          throw new Error("modulus-length must be an integer value of at least 2048 bits");
        }

        const { privateKey, publicKey } = generateKeyPairSync("rsa", {
          modulusLength,
          publicKeyEncoding: {
            type: "spki",
            format: "pem"
          },
          privateKeyEncoding: {
            type: "pkcs8",
            format: "pem"
          }
        });

        await writeFile(privateOutPath, privateKey, { encoding: "utf8" });
        await writeFile(publicOutPath, publicKey, { encoding: "utf8" });

        console.log(`Private key written to ${privateOutPath}`);
        console.log(`Public key written to ${publicOutPath}`);
      }
};

function ensureString(value: unknown, label: string): string {
  if (typeof value !== "string" || value.length === 0) {
    throw new Error(`${label} must be a non-empty string`);
  }

  return value;
}

function resolveFromRoot(targetPath: string): string {
  return resolve(EXECUTION_ROOT, targetPath);
}

yargs(hideBin(process.argv))
  .scriptName("tpp-integrity")
  .command(signCommand)
  .command(verifyCommand)
  .command(keygenCommand)
  .demandCommand(1, "Specify a command: sign, verify, or generate-keys")
  .strict()
  .help()
  .alias("h", "help")
  .showHelpOnFail(false)
  .parseAsync()
  .catch((error: unknown) => {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
  });
