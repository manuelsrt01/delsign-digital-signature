/**
 * Penyimpanan Direktori Kunci Publik (sisi server).
 * - Utama  : file lokal `data/public-keys.json`
 * - Fallback: in-memory store (otomatis aktif di lingkungan read-only /
 *   serverless seperti Vercel, di mana penulisan file gagal dengan EROFS/EACCES).
 * Server HANYA pernah menyimpan kunci publik.
 */
import { readFile, writeFile, mkdir } from 'node:fs/promises';
import path from 'node:path';
import { SEED_KEYS } from './seed-keys.js';

const DATA_FILE = path.resolve(process.cwd(), 'data', 'public-keys.json');

/** @type {any[] | null} */
let memoryStore = null;
/** @type {'file' | 'memory'} */
let mode = 'file';

const clone = (v) => JSON.parse(JSON.stringify(v));

function mergeSeeds(list) {
	const ids = new Set(list.map((k) => k.id));
	return [...SEED_KEYS.filter((s) => !ids.has(s.id)).map(clone), ...list];
}

async function load() {
	if (memoryStore) return memoryStore;
	try {
		const raw = await readFile(DATA_FILE, 'utf8');
		const parsed = JSON.parse(raw);
		memoryStore = mergeSeeds(Array.isArray(parsed) ? parsed : []);
	} catch {
		memoryStore = clone(SEED_KEYS);
	}
	return memoryStore;
}

async function persist() {
	if (mode === 'memory') return;
	try {
		await mkdir(path.dirname(DATA_FILE), { recursive: true });
		await writeFile(DATA_FILE, JSON.stringify(memoryStore, null, '\t') + '\n', 'utf8');
	} catch (err) {
		mode = 'memory';
		console.warn(`[keystore] Filesystem read-only (${err?.code || err}). Beralih ke in-memory store.`);
	}
}

export async function listKeys() {
	return clone(await load());
}

export async function addKey(record) {
	const list = await load();
	const existing = list.find((k) => k.fingerprint === record.fingerprint);
	if (existing) return { record: clone(existing), duplicate: true };
	list.push(record);
	await persist();
	return { record: clone(record), duplicate: false };
}

export function storageMode() {
	return mode;
}
