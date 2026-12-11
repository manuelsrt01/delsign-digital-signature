import { json } from '@sveltejs/kit';
import { listKeys, addKey, storageMode } from '$lib/server/keystore.js';
import { generateKeyFingerprint } from '$lib/crypto.js';

const B64URL_32 = /^[A-Za-z0-9_-]{43}$/; // 32 byte koordinat P-256 dalam base64url
const PRIVATE_FIELDS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'k'];

/** Deteksi rekursif field kunci privat di mana pun dalam payload */
function containsPrivateMaterial(obj, depth = 0) {
	if (!obj || typeof obj !== 'object' || depth > 5) return false;
	for (const [key, val] of Object.entries(obj)) {
		if (key === 'd') return true;
		if (key === 'publicKeyJwk' || key === 'jwk') {
			if (val && typeof val === 'object' && PRIVATE_FIELDS.some((f) => f in val)) return true;
		}
		if (/private/i.test(key)) return true;
		if (typeof val === 'string' && val.includes('PRIVATE KEY')) return true;
		if (typeof val === 'object' && containsPrivateMaterial(val, depth + 1)) return true;
	}
	return false;
}

const clean = (v, max) =>
	String(v ?? '')
		.replace(/[<>]/g, '')
		.trim()
		.slice(0, max);

/** GET /api/keys — daftar kunci publik terdaftar */
export async function GET() {
	const keys = await listKeys();
	return json(
		{ keys, storage: storageMode() },
		{ headers: { 'cache-control': 'no-store' } }
	);
}

/** POST /api/keys — publikasi kunci publik baru */
export async function POST({ request }) {
	let body;
	try {
		body = await request.json();
	} catch {
		return json({ error: 'Payload harus JSON.' }, { status: 400 });
	}

	if (containsPrivateMaterial(body)) {
		return json(
			{ error: 'DITOLAK: payload mengandung material kunci privat (field "d"). Kunci privat tidak boleh dikirim ke server.' },
			{ status: 400 }
		);
	}

	const jwk = body?.publicKeyJwk;
	if (!jwk || jwk.kty !== 'EC' || jwk.crv !== 'P-256' || !B64URL_32.test(jwk.x || '') || !B64URL_32.test(jwk.y || '')) {
		return json({ error: 'publicKeyJwk harus JWK EC P-256 yang valid (kty, crv, x, y).' }, { status: 400 });
	}

	const ownerName = clean(body.ownerName, 120);
	if (!ownerName) return json({ error: 'ownerName wajib diisi.' }, { status: 400 });

	// Validasi titik pada kurva via Web Crypto + hitung fingerprint di server
	const publicKeyJwk = { crv: 'P-256', kty: 'EC', x: jwk.x, y: jwk.y };
	try {
		await crypto.subtle.importKey('jwk', publicKeyJwk, { name: 'ECDSA', namedCurve: 'P-256' }, true, ['verify']);
	} catch {
		return json({ error: 'Koordinat (x, y) bukan titik valid pada kurva P-256.' }, { status: 400 });
	}
	const fingerprint = await generateKeyFingerprint(publicKeyJwk);
	if (body.fingerprint && body.fingerprint !== fingerprint) {
		return json({ error: 'Fingerprint tidak cocok dengan kunci publik.' }, { status: 400 });
	}

	// Whitelist: hanya field yang diizinkan yang disimpan
	const record = {
		id: `key-${crypto.randomUUID()}`,
		ownerName,
		role: clean(body.role, 120) || '-',
		fingerprint,
		publicKeyJwk,
		createdAt: new Date().toISOString()
	};

	const { record: saved, duplicate } = await addKey(record);
	return json({ key: saved, duplicate, storage: storageMode() }, { status: duplicate ? 200 : 201 });
}
