/**
 * The encrypted backup envelope of `lanforge-crypto` (`crates/core/lanforge-crypto/src/backup.rs`),
 * sealed and opened in the browser so the password never reaches the daemon: Argon2id key
 * derivation + XChaCha20-Poly1305, the whole header authenticated as associated data. A file
 * from `lanforge config backup` opens here and one made here restores with the CLI.
 *
 * The plaintext is the backup bundle's JSON as bytes, never parsed here (it holds 64-bit
 * numbers a JS number cannot carry).
 */
import { argon2id } from "hash-wasm";
import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";

const FORMAT = "lanforge-backup";
const VERSION = 1;
const KDF_ALG = "argon2id";
const CIPHER_ALG = "xchacha20poly1305";
const SALT_LEN = 16;
const NONCE_LEN = 24;
const KEY_LEN = 32;

/** Cost of new backups, as the CLI: 64 MiB, 3 passes, 1 lane. */
const M_COST = 64 * 1024;
const T_COST = 3;
const P_COST = 1;

/** Upper bounds accepted from a file (`m_cost` in KiB), as the CLI. */
const MAX_M_COST = 1024 * 1024;
const MAX_T_COST = 16;
const MAX_P_COST = 8;

export interface BackupEnvelope {
	format: string;
	version: number;
	kdf: { alg: string; m_cost: number; t_cost: number; p_cost: number; salt: string };
	cipher: { alg: string; nonce: string };
	ciphertext: string;
}

export class BackupError extends Error {}

const utf8 = new TextEncoder();

function toBase64(bytes: Uint8Array): string {
	let binary = "";
	for (let i = 0; i < bytes.length; i += 0x8000) {
		binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
	}
	return btoa(binary);
}

function fromBase64(text: string): Uint8Array {
	const binary = atob(text);
	const bytes = new Uint8Array(binary.length);
	for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
	return bytes;
}

/** The canonical header bytes (AAD, version 1): see the Rust module docs. */
function aad(env: BackupEnvelope, salt: Uint8Array, nonce: Uint8Array): Uint8Array {
	const parts: Uint8Array[] = [];
	const u32 = (n: number) => {
		const b = new Uint8Array(4);
		new DataView(b.buffer).setUint32(0, n, false);
		parts.push(b);
	};
	const bytes = (b: Uint8Array) => {
		u32(b.length);
		parts.push(b);
	};
	bytes(utf8.encode(env.format));
	u32(env.version);
	bytes(utf8.encode(env.kdf.alg));
	u32(env.kdf.m_cost);
	u32(env.kdf.t_cost);
	u32(env.kdf.p_cost);
	bytes(salt);
	bytes(utf8.encode(env.cipher.alg));
	bytes(nonce);
	const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
	let at = 0;
	for (const p of parts) {
		out.set(p, at);
		at += p.length;
	}
	return out;
}

function deriveKey(password: string, salt: Uint8Array, m: number, t: number, p: number) {
	return argon2id({
		password,
		salt,
		memorySize: m,
		iterations: t,
		parallelism: p,
		hashLength: KEY_LEN,
		outputType: "binary",
	});
}

/** Seals `plaintext` under `password`; returns the envelope as the file's JSON text. */
export async function sealBackup(password: string, plaintext: Uint8Array): Promise<string> {
	const salt = crypto.getRandomValues(new Uint8Array(SALT_LEN));
	const nonce = crypto.getRandomValues(new Uint8Array(NONCE_LEN));
	const env: BackupEnvelope = {
		format: FORMAT,
		version: VERSION,
		kdf: { alg: KDF_ALG, m_cost: M_COST, t_cost: T_COST, p_cost: P_COST, salt: toBase64(salt) },
		cipher: { alg: CIPHER_ALG, nonce: toBase64(nonce) },
		ciphertext: "",
	};
	const key = await deriveKey(password, salt, M_COST, T_COST, P_COST);
	try {
		env.ciphertext = toBase64(xchacha20poly1305(key, nonce, aad(env, salt, nonce)).encrypt(plaintext));
	} finally {
		key.fill(0);
	}
	return JSON.stringify(env, null, 2);
}

/** Opens a backup file's text; a wrong password and any tampering both fail the same way. */
export async function openBackup(
	password: string,
	text: string,
): Promise<Uint8Array<ArrayBuffer>> {
	let env: BackupEnvelope;
	let salt: Uint8Array, nonce: Uint8Array, ciphertext: Uint8Array;
	try {
		env = JSON.parse(text);
		salt = fromBase64(env.kdf.salt);
		nonce = fromBase64(env.cipher.nonce);
		ciphertext = fromBase64(env.ciphertext);
	} catch {
		throw new BackupError("the file is not a lanforge backup");
	}
	if (env.format !== FORMAT || env.version !== VERSION) {
		throw new BackupError("not a lanforge backup or unsupported version");
	}
	if (env.kdf.alg !== KDF_ALG || env.cipher.alg !== CIPHER_ALG) {
		throw new BackupError("unsupported algorithm in backup header");
	}
	const { m_cost, t_cost, p_cost } = env.kdf;
	if (
		!(m_cost >= 8 && m_cost <= MAX_M_COST) ||
		!(t_cost >= 1 && t_cost <= MAX_T_COST) ||
		!(p_cost >= 1 && p_cost <= MAX_P_COST) ||
		nonce.length !== NONCE_LEN
	) {
		throw new BackupError("backup key-derivation parameters are out of range");
	}
	const key = await deriveKey(password, salt, m_cost, t_cost, p_cost);
	try {
		const plain = xchacha20poly1305(key, nonce, aad(env, salt, nonce)).decrypt(ciphertext);
		return new Uint8Array(plain);
	} catch {
		throw new BackupError("wrong password or corrupted backup");
	} finally {
		key.fill(0);
	}
}
