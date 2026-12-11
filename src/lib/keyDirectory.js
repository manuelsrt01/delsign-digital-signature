/**
 * Direktori Kunci Publik sisi klien — persistensi hybrid:
 *   server (/api/keys) ∪ localStorage
 * Kunci yang dipublikasikan disalin ke localStorage sehingga tetap tersedia
 * walau serverless function Vercel mengalami cold start (in-memory store reset).
 */
const LS_KEY = 'delsign.publicKeyDirectory.v1';

function readLocal() {
	if (typeof localStorage === 'undefined') return [];
	try {
		const arr = JSON.parse(localStorage.getItem(LS_KEY) || '[]');
		return Array.isArray(arr) ? arr : [];
	} catch {
		return [];
	}
}

function writeLocal(list) {
	if (typeof localStorage === 'undefined') return;
	localStorage.setItem(LS_KEY, JSON.stringify(list));
}

/** Simpan hanya field publik yang diizinkan */
function sanitize(rec) {
	const { crv, kty, x, y } = rec.publicKeyJwk || {};
	return {
		id: rec.id,
		ownerName: rec.ownerName,
		role: rec.role,
		fingerprint: rec.fingerprint,
		publicKeyJwk: { crv, kty, x, y },
		createdAt: rec.createdAt
	};
}

function rememberLocal(rec) {
	const list = readLocal().filter((k) => k.fingerprint !== rec.fingerprint);
	list.push(sanitize(rec));
	writeLocal(list);
}

/**
 * Ambil direktori gabungan. Kunci lokal yang hilang dari server (akibat cold start)
 * dipublikasikan ulang secara diam-diam.
 * @returns {Promise<{ keys: any[], storage: string, online: boolean }>}
 */
export async function fetchDirectory(fetchFn = fetch) {
	const local = readLocal();
	let serverKeys = [];
	let storage = 'offline';
	let online = false;
	try {
		const res = await fetchFn('/api/keys', { cache: 'no-store' });
		if (res.ok) {
			const data = await res.json();
			serverKeys = data.keys || [];
			storage = data.storage;
			online = true;
		}
	} catch {
		/* offline: pakai localStorage saja */
	}

	const byFp = new Map();
	for (const k of serverKeys) byFp.set(k.fingerprint, { ...k, source: 'server' });
	const missing = [];
	for (const k of local) {
		if (byFp.has(k.fingerprint)) {
			byFp.get(k.fingerprint).source = 'server+local';
		} else {
			byFp.set(k.fingerprint, { ...k, source: 'local' });
			missing.push(k);
		}
	}

	if (online && missing.length) {
		// Re-sync ke server (best effort, tidak memblokir UI)
		Promise.allSettled(
			missing.map((k) =>
				fetchFn('/api/keys', {
					method: 'POST',
					headers: { 'content-type': 'application/json' },
					body: JSON.stringify({ ownerName: k.ownerName, role: k.role, fingerprint: k.fingerprint, publicKeyJwk: k.publicKeyJwk })
				})
			)
		);
	}

	const keys = [...byFp.values()].sort((a, b) => String(a.createdAt).localeCompare(String(b.createdAt)));
	return { keys, storage, online };
}

/**
 * Publikasikan kunci publik. HANYA field publik yang dikirim.
 */
export async function publishPublicKey({ ownerName, role, fingerprint, publicKeyJwk }) {
	const { crv, kty, x, y } = publicKeyJwk;
	const payload = { ownerName, role, fingerprint, publicKeyJwk: { crv, kty, x, y } };
	try {
		const res = await fetch('/api/keys', {
			method: 'POST',
			headers: { 'content-type': 'application/json' },
			body: JSON.stringify(payload)
		});
		const data = await res.json();
		if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
		rememberLocal(data.key);
		return { key: data.key, duplicate: data.duplicate, server: true };
	} catch (err) {
		if (err instanceof TypeError) {
			// Jaringan gagal → simpan lokal saja
			const rec = { id: `local-${fingerprint}`, ...payload, createdAt: new Date().toISOString() };
			rememberLocal(rec);
			return { key: rec, duplicate: false, server: false };
		}
		throw err;
	}
}
