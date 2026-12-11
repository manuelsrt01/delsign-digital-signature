/**
 * DelSign — Modul Kriptografi Inti (100% sisi klien)
 * ---------------------------------------------------
 * Seluruh operasi kriptografi menggunakan Web Crypto API (`crypto.subtle`).
 * Kunci privat TIDAK PERNAH dikirim ke server — modul ini tidak melakukan
 * request jaringan sama sekali.
 *
 * Skema   : ECDSA (FIPS 186-4) di atas kurva NIST P-256 (secp256r1)
 * Hash    : SHA-256
 * Format  : Signature IEEE P1363 (r || s), masing-masing 32 byte
 *
 * Catatan: modul ditulis isomorfik (memakai `globalThis.crypto`, yang di
 * browser identik dengan `window.crypto`) sehingga juga bisa diuji di Node.js ≥ 20.
 */

/** Parameter algoritma Web Crypto */
export const ECDSA_PARAMS = Object.freeze({ name: 'ECDSA', namedCurve: 'P-256' });
export const SIGN_PARAMS = Object.freeze({ name: 'ECDSA', hash: { name: 'SHA-256' } });

export const SIGNATURE_VERSION = '1.0';
export const SIGNATURE_ALGORITHM = 'ECDSA-P256-SHA256';

/** Parameter domain kurva NIST P-256 (untuk visualisasi edukatif X-Ray) */
export const P256 = Object.freeze({
	p: 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn,
	a: 0xffffffff00000001000000000000000000000000fffffffffffffffffffffffcn, // a = -3 mod p
	b: 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn,
	Gx: 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n,
	Gy: 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n,
	n: 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n
});

function getSubtle() {
	const c = globalThis.crypto;
	if (!c || !c.subtle) {
		throw new Error(
			'Web Crypto API (crypto.subtle) tidak tersedia. Gunakan browser modern melalui HTTPS atau localhost.'
		);
	}
	return c.subtle;
}

/* ------------------------------------------------------------------ */
/*  Encoding helpers                                                   */
/* ------------------------------------------------------------------ */

/** @param {ArrayBuffer|Uint8Array} buf */
export function bufToHex(buf) {
	const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
	let out = '';
	for (let i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, '0');
	return out;
}

/** @param {string} hex */
export function hexToBytes(hex) {
	const clean = String(hex).trim().replace(/^0x/i, '').replace(/[\s:]/g, '');
	if (clean.length % 2 !== 0 || /[^0-9a-f]/i.test(clean)) {
		throw new Error('String hex tidak valid.');
	}
	const out = new Uint8Array(clean.length / 2);
	for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.substr(i * 2, 2), 16);
	return out;
}

/** @param {ArrayBuffer|Uint8Array} buf */
export function bufToBase64(buf) {
	const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
	let bin = '';
	const CHUNK = 0x8000;
	for (let i = 0; i < bytes.length; i += CHUNK) {
		bin += String.fromCharCode.apply(null, Array.from(bytes.subarray(i, i + CHUNK)));
	}
	return btoa(bin);
}

/** @param {string} b64 */
export function base64ToBuf(b64) {
	const bin = atob(String(b64).replace(/\s+/g, ''));
	const out = new Uint8Array(bin.length);
	for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
	return out.buffer;
}

/** @param {string} b64url */
export function base64UrlToBytes(b64url) {
	let b64 = String(b64url).replace(/-/g, '+').replace(/_/g, '/');
	while (b64.length % 4) b64 += '=';
	return new Uint8Array(base64ToBuf(b64));
}

/** base64url (koordinat JWK) → hex 64 karakter */
export function base64UrlToHex(b64url) {
	return bufToHex(base64UrlToBytes(b64url));
}

/** Membungkus DER biner menjadi PEM dengan baris 64 karakter */
export function derToPem(der, label) {
	const b64 = bufToBase64(der);
	const lines = b64.match(/.{1,64}/g) || [];
	return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----\n`;
}

/**
 * Parser PEM: hapus header/footer `-----BEGIN ...-----` / `-----END ...-----`,
 * dekode Base64 → ArrayBuffer.
 * @param {string} pem
 * @returns {{ label: string, der: ArrayBuffer }}
 */
export function pemToDer(pem) {
	const text = String(pem);
	const m = text.match(/-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/);
	if (!m) throw new Error('Format PEM tidak valid: header/footer -----BEGIN/END----- tidak ditemukan.');
	const label = m[1].trim();
	const body = m[2].replace(/[\r\n\s]/g, '');
	try {
		return { label, der: base64ToBuf(body) };
	} catch {
		throw new Error('Isi PEM bukan Base64 yang valid.');
	}
}

/* ------------------------------------------------------------------ */
/*  Deteksi & normalisasi input kunci                                  */
/* ------------------------------------------------------------------ */

/**
 * Menerima: objek JWK, string JSON JWK, string PEM, atau objek pembungkus
 * (mis. entri direktori `{ publicKeyJwk }` / file `.sig.json`).
 * @returns {{ type: 'jwk', jwk: any } | { type: 'pem', label: string, der: ArrayBuffer }}
 */
export function parseKeyInput(input) {
	if (input == null) throw new Error('Kunci tidak diberikan.');

	if (typeof input === 'string') {
		const text = input.trim().replace(/^\uFEFF/, '');
		if (text.includes('-----BEGIN')) {
			const { label, der } = pemToDer(text);
			return { type: 'pem', label, der };
		}
		if (text.startsWith('{')) {
			let obj;
			try {
				obj = JSON.parse(text);
			} catch {
				throw new Error('File kunci JSON/JWK tidak dapat di-parse.');
			}
			return parseKeyInput(obj);
		}
		throw new Error('Format kunci tidak dikenali. Gunakan file .jwk/.json (JWK) atau .pem.');
	}

	if (typeof input === 'object') {
		if (input.kty) return { type: 'jwk', jwk: input };
		if (input.privateKeyJwk?.kty) return { type: 'jwk', jwk: input.privateKeyJwk };
		if (input.publicKeyJwk?.kty) return { type: 'jwk', jwk: input.publicKeyJwk };
		throw new Error('Objek JSON tidak mengandung JWK (field "kty" tidak ditemukan).');
	}
	throw new Error('Tipe input kunci tidak didukung.');
}

function assertP256Jwk(jwk) {
	if (jwk.kty !== 'EC') throw new Error(`JWK harus bertipe "EC" (ditemukan: "${jwk.kty}").`);
	if (jwk.crv !== 'P-256') throw new Error(`Kurva harus "P-256" (ditemukan: "${jwk.crv}").`);
	if (!jwk.x || !jwk.y) throw new Error('JWK tidak memiliki koordinat x / y.');
}

/** Hanya field publik kanonikal { crv, kty, x, y } */
export function toPublicJwk(jwk) {
	assertP256Jwk(jwk);
	return { crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y };
}

/* ------------------------------------------------------------------ */
/*  Import kunci                                                       */
/* ------------------------------------------------------------------ */

/**
 * Impor kunci privat (JWK atau PEM PKCS#8) sebagai CryptoKey ECDSA P-256.
 * Kunci diimpor `extractable: true` HANYA agar koordinat publik (x, y)
 * dapat diturunkan secara lokal untuk disematkan ke berkas tanda tangan.
 * @returns {Promise<{ privateKey: CryptoKey, publicKeyJwk: any }>}
 */
export async function importPrivateKey(input) {
	const subtle = getSubtle();
	const parsed = parseKeyInput(input);
	let privateKey;

	if (parsed.type === 'jwk') {
		const jwk = parsed.jwk;
		assertP256Jwk(jwk);
		if (!jwk.d) throw new Error('JWK ini adalah kunci PUBLIK (field "d" tidak ada). Unggah kunci privat.');
		privateKey = await subtle.importKey(
			'jwk',
			{ kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y, d: jwk.d, ext: true },
			ECDSA_PARAMS,
			true,
			['sign']
		);
	} else {
		if (parsed.label === 'EC PRIVATE KEY') {
			throw new Error(
				'Format SEC1 ("EC PRIVATE KEY") tidak didukung Web Crypto. Konversi ke PKCS#8: openssl pkcs8 -topk8 -nocrypt -in key.pem -out key-pkcs8.pem'
			);
		}
		if (parsed.label !== 'PRIVATE KEY') {
			throw new Error(`PEM berlabel "${parsed.label}" bukan kunci privat PKCS#8 ("PRIVATE KEY").`);
		}
		try {
			privateKey = await subtle.importKey('pkcs8', parsed.der, ECDSA_PARAMS, true, ['sign']);
		} catch {
			throw new Error('Gagal mengimpor PKCS#8: pastikan kunci adalah ECDSA kurva P-256.');
		}
	}

	const exported = await subtle.exportKey('jwk', privateKey);
	return { privateKey, publicKeyJwk: toPublicJwk(exported) };
}

/**
 * Impor kunci publik (JWK atau PEM SPKI) sebagai CryptoKey untuk `verify`.
 * Jika diberi JWK privat, field `d` dibuang sehingga hanya bagian publik yang dipakai.
 * @returns {Promise<CryptoKey>}
 */
export async function importPublicKey(input) {
	const subtle = getSubtle();
	const parsed = parseKeyInput(input);

	if (parsed.type === 'jwk') {
		const pub = toPublicJwk(parsed.jwk);
		try {
			return await subtle.importKey('jwk', { ...pub, ext: true }, ECDSA_PARAMS, true, ['verify']);
		} catch {
			throw new Error('Koordinat JWK tidak valid / titik tidak berada pada kurva P-256.');
		}
	}

	if (parsed.label === 'PUBLIC KEY') {
		try {
			return await subtle.importKey('spki', parsed.der, ECDSA_PARAMS, true, ['verify']);
		} catch {
			throw new Error('Gagal mengimpor SPKI: pastikan kunci publik adalah ECDSA kurva P-256.');
		}
	}
	if (parsed.label === 'PRIVATE KEY') {
		throw new Error('File ini adalah kunci PRIVAT. Untuk verifikasi gunakan kunci PUBLIK (.jwk / .pem SPKI).');
	}
	throw new Error(`PEM berlabel "${parsed.label}" bukan kunci publik SPKI ("PUBLIC KEY").`);
}

/**
 * Helper: kunci publik apa pun (PEM SPKI / JWK / CryptoKey) → JWK publik kanonikal,
 * agar koordinat x, y & fingerprint selalu dapat ditampilkan di UI.
 */
export async function publicKeyToJwk(input) {
	const subtle = getSubtle();
	if (typeof CryptoKey !== 'undefined' && input instanceof CryptoKey) {
		return toPublicJwk(await subtle.exportKey('jwk', input));
	}
	const parsed = parseKeyInput(input);
	if (parsed.type === 'jwk') return toPublicJwk(parsed.jwk);
	const key = await importPublicKey(input);
	return toPublicJwk(await subtle.exportKey('jwk', key));
}

/** Alias eksplisit: PEM SPKI → JWK publik */
export const publicKeyPemToJwk = publicKeyToJwk;

/** JWK publik → PEM SPKI */
export async function publicJwkToPem(jwk) {
	const subtle = getSubtle();
	const key = await subtle.importKey('jwk', { ...toPublicJwk(jwk), ext: true }, ECDSA_PARAMS, true, ['verify']);
	return derToPem(await subtle.exportKey('spki', key), 'PUBLIC KEY');
}

/* ------------------------------------------------------------------ */
/*  Fingerprint                                                        */
/* ------------------------------------------------------------------ */

/**
 * SHA-256 dari JSON kanonikal `{ crv, kty, x, y }` (urutan leksikografis,
 * sesuai RFC 7638), ambil 8 byte pertama → "A1B2:C3D4:E5F6:7890".
 */
export async function generateKeyFingerprint(publicKeyJwk) {
	const pub = toPublicJwk(publicKeyJwk);
	const canonical = JSON.stringify({ crv: pub.crv, kty: pub.kty, x: pub.x, y: pub.y });
	const digest = await getSubtle().digest('SHA-256', new TextEncoder().encode(canonical));
	const hex = bufToHex(new Uint8Array(digest).slice(0, 8)).toUpperCase();
	return hex.match(/.{4}/g).join(':');
}

/* ------------------------------------------------------------------ */
/*  Pembangkitan pasangan kunci                                        */
/* ------------------------------------------------------------------ */

/**
 * Bangkitkan pasangan kunci ECDSA P-256 menggunakan CSPRNG browser.
 */
export async function generateECDSAKeyPair() {
	const subtle = getSubtle();
	const keyPair = await subtle.generateKey(ECDSA_PARAMS, true, ['sign', 'verify']);

	const [privateKeyJwk, publicKeyJwkRaw, pkcs8, spki] = await Promise.all([
		subtle.exportKey('jwk', keyPair.privateKey),
		subtle.exportKey('jwk', keyPair.publicKey),
		subtle.exportKey('pkcs8', keyPair.privateKey),
		subtle.exportKey('spki', keyPair.publicKey)
	]);

	const publicKeyJwk = toPublicJwk(publicKeyJwkRaw);
	const fingerprint = await generateKeyFingerprint(publicKeyJwk);

	return {
		privateKey: keyPair.privateKey,
		publicKey: keyPair.publicKey,
		privateKeyJwk,
		publicKeyJwk,
		privateKeyPem: derToPem(pkcs8, 'PRIVATE KEY'),
		publicKeyPem: derToPem(spki, 'PUBLIC KEY'),
		fingerprint,
		publicKeyCoords: { x: base64UrlToHex(publicKeyJwk.x), y: base64UrlToHex(publicKeyJwk.y) }
	};
}

/* ------------------------------------------------------------------ */
/*  Hash dokumen                                                       */
/* ------------------------------------------------------------------ */

/**
 * SHA-256 untuk berkas biner/teks apa pun (PDF, DOCX, PNG/JPG, TXT, ...).
 * @param {ArrayBuffer|Uint8Array} arrayBuffer
 * @returns {Promise<{ hex: string, base64: string, bytes: Uint8Array }>}
 */
export async function hashDocument(arrayBuffer) {
	const digest = await getSubtle().digest('SHA-256', arrayBuffer);
	const bytes = new Uint8Array(digest);
	return { hex: bufToHex(bytes), base64: bufToBase64(bytes), bytes };
}

/* ------------------------------------------------------------------ */
/*  Penandatanganan                                                    */
/* ------------------------------------------------------------------ */

/**
 * Tanda tangani dokumen dengan ECDSA P-256 / SHA-256.
 * Web Crypto meng-hash dokumen secara internal (e = SHA-256(M)) dan
 * membangkitkan nonce efemeral k dari CSPRNG bawaan. Hasilnya berformat
 * IEEE P1363: 64 byte = r (32 byte) || s (32 byte).
 *
 * @param {ArrayBuffer|Uint8Array} fileBuffer
 * @param {object|string|CryptoKey} privateKeyJwkOrPem
 * @param {{ signerName?: string, signerRole?: string, fileName?: string, fileSize?: number }} metadata
 */
export async function signDocument(fileBuffer, privateKeyJwkOrPem, metadata = {}) {
	const subtle = getSubtle();
	let privateKey, publicKeyJwk;

	if (typeof CryptoKey !== 'undefined' && privateKeyJwkOrPem instanceof CryptoKey) {
		privateKey = privateKeyJwkOrPem;
		publicKeyJwk = toPublicJwk(await subtle.exportKey('jwk', privateKey));
	} else {
		({ privateKey, publicKeyJwk } = await importPrivateKey(privateKeyJwkOrPem));
	}

	const [sigBuf, hash, keyFingerprint] = await Promise.all([
		subtle.sign(SIGN_PARAMS, privateKey, fileBuffer),
		hashDocument(fileBuffer),
		generateKeyFingerprint(publicKeyJwk)
	]);

	const sig = new Uint8Array(sigBuf);
	if (sig.length !== 64) throw new Error(`Panjang signature tidak terduga: ${sig.length} byte (harus 64).`);

	return {
		version: SIGNATURE_VERSION,
		algorithm: SIGNATURE_ALGORITHM,
		curve: 'P-256',
		hashAlgorithm: 'SHA-256',
		signerName: metadata.signerName || 'Tanpa Nama',
		signerRole: metadata.signerRole || '-',
		timestamp: new Date().toISOString(),
		fileName: metadata.fileName || 'dokumen',
		fileSize: metadata.fileSize ?? (fileBuffer.byteLength || 0),
		keyFingerprint,
		// Hanya untuk pembanding visual Avalanche Meter — TIDAK dipakai untuk menentukan validitas.
		referenceHashHex: hash.hex,
		signature: {
			r: bufToHex(sig.slice(0, 32)),
			s: bufToHex(sig.slice(32, 64)),
			rawBase64: bufToBase64(sig)
		},
		publicKeyJwk
	};
}

/* ------------------------------------------------------------------ */
/*  Verifikasi                                                         */
/* ------------------------------------------------------------------ */

/** Parse & validasi struktur berkas tanda tangan */
export function parseSignatureFile(signatureJson) {
	let obj = signatureJson;
	if (typeof obj === 'string') {
		try {
			obj = JSON.parse(obj.replace(/^\uFEFF/, ''));
		} catch {
			throw new Error('Berkas tanda tangan bukan JSON yang valid.');
		}
	}
	if (!obj || typeof obj !== 'object' || !obj.signature) {
		throw new Error('Berkas tanda tangan tidak memiliki field "signature".');
	}
	const { r, s } = obj.signature;
	const hex64 = /^[0-9a-fA-F]{64}$/;
	if (!hex64.test(r || '') || !hex64.test(s || '')) {
		throw new Error('Komponen signature r / s harus berupa hex 64 karakter (256-bit).');
	}
	if (obj.algorithm && obj.algorithm !== SIGNATURE_ALGORITHM) {
		throw new Error(`Algoritma "${obj.algorithm}" tidak didukung (harus ${SIGNATURE_ALGORITHM}).`);
	}
	return obj;
}

/**
 * Verifikasi detached signature. Status `isValid` MURNI berasal dari
 * `crypto.subtle.verify` (yang secara internal menghitung v = x(u1·G + u2·Q) mod n
 * dan membandingkan v == r). `referenceHashHex` TIDAK dipakai untuk keputusan.
 *
 * @param {ArrayBuffer|Uint8Array} fileBuffer
 * @param {object|string} signatureJson
 * @param {object|string|CryptoKey} publicKeyJwkOrPem
 */
export async function verifyDocument(fileBuffer, signatureJson, publicKeyJwkOrPem) {
	const subtle = getSubtle();
	const sigObj = parseSignatureFile(signatureJson);

	// 1. Hash ulang dokumen secara independen
	const recomputed = await hashDocument(fileBuffer);

	// 2. Impor kunci publik (JWK / PEM / CryptoKey)
	let publicKey;
	if (typeof CryptoKey !== 'undefined' && publicKeyJwkOrPem instanceof CryptoKey) {
		publicKey = publicKeyJwkOrPem;
	} else {
		publicKey = await importPublicKey(publicKeyJwkOrPem);
	}
	const usedJwk = toPublicJwk(await subtle.exportKey('jwk', publicKey));
	const usedFingerprint = await generateKeyFingerprint(usedJwk);

	// 3. Rekonstruksi signature 64-byte: r || s
	const signatureBuffer = new Uint8Array(64);
	signatureBuffer.set(hexToBytes(sigObj.signature.r), 0);
	signatureBuffer.set(hexToBytes(sigObj.signature.s), 32);

	// 4. Verifikasi matematis ECDSA oleh Web Crypto
	const isValid = await subtle.verify(SIGN_PARAMS, publicKey, signatureBuffer, fileBuffer);

	return {
		isValid,
		recomputedHashHex: recomputed.hex,
		recomputedHashBase64: recomputed.base64,
		signatureR: sigObj.signature.r.toLowerCase(),
		signatureS: sigObj.signature.s.toLowerCase(),
		publicKeyCoords: { x: base64UrlToHex(usedJwk.x), y: base64UrlToHex(usedJwk.y) },
		fingerprintMatch: !!sigObj.keyFingerprint && sigObj.keyFingerprint === usedFingerprint,
		// Info diagnostik tambahan (tidak memengaruhi isValid)
		usedFingerprint,
		usedPublicKeyJwk: usedJwk,
		signatureFingerprint: sigObj.keyFingerprint || null,
		referenceHashHex: sigObj.referenceHashHex || null,
		signatureMeta: {
			signerName: sigObj.signerName,
			signerRole: sigObj.signerRole,
			timestamp: sigObj.timestamp,
			fileName: sigObj.fileName,
			fileSize: sigObj.fileSize
		}
	};
}

/* ------------------------------------------------------------------ */
/*  Avalanche effect                                                   */
/* ------------------------------------------------------------------ */

/**
 * Hamming distance antara dua digest SHA-256 (256-bit).
 * @param {string} hashHexA
 * @param {string} hashHexB
 */
export function calculateAvalancheEffect(hashHexA, hashHexB) {
	const a = hexToBytes(hashHexA);
	const b = hexToBytes(hashHexB);
	if (a.length !== 32 || b.length !== 32) throw new Error('Kedua hash harus 64 karakter hex (256-bit).');
	let changedBits = 0;
	const bitDiff = [];
	for (let i = 0; i < 32; i++) {
		let x = a[i] ^ b[i];
		for (let bit = 7; bit >= 0; bit--) bitDiff.push(((x >> bit) & 1) === 1);
		while (x) {
			changedBits += x & 1;
			x >>= 1;
		}
	}
	return {
		changedBits,
		totalBits: 256,
		percentage: Math.round((changedBits / 256) * 10000) / 100,
		bitDiff
	};
}

/* ------------------------------------------------------------------ */
/*  Jejak verifikasi matematis (EDUKATIF)                               */
/* ------------------------------------------------------------------ */
/*  Implementasi BigInt di bawah HANYA untuk visualisasi panel X-Ray.  */
/*  Keputusan valid/tidak valid tetap 100% dari crypto.subtle.verify.  */

const mod = (a, m) => ((a % m) + m) % m;

function modInv(a, m) {
	let [oldR, r] = [mod(a, m), m];
	let [oldS, s] = [1n, 0n];
	while (r !== 0n) {
		const q = oldR / r;
		[oldR, r] = [r, oldR - q * r];
		[oldS, s] = [s, oldS - q * s];
	}
	if (oldR !== 1n) throw new Error('Tidak memiliki invers modular.');
	return mod(oldS, m);
}

// Koordinat Jacobian (X, Y, Z) untuk efisiensi; null = titik di tak hingga (O)
function jDouble(P) {
	if (!P) return null;
	const { p } = P256;
	const [X, Y, Z] = P;
	if (Y === 0n) return null;
	const YY = mod(Y * Y, p);
	const S = mod(4n * X * YY, p);
	const ZZ = mod(Z * Z, p);
	const M = mod(3n * (X - ZZ) * (X + ZZ), p); // a = -3
	const X3 = mod(M * M - 2n * S, p);
	const Y3 = mod(M * (S - X3) - 8n * YY * YY, p);
	const Z3 = mod(2n * Y * Z, p);
	return [X3, Y3, Z3];
}

function jAdd(P, Q) {
	if (!P) return Q;
	if (!Q) return P;
	const { p } = P256;
	const [X1, Y1, Z1] = P;
	const [X2, Y2, Z2] = Q;
	const Z1Z1 = mod(Z1 * Z1, p);
	const Z2Z2 = mod(Z2 * Z2, p);
	const U1 = mod(X1 * Z2Z2, p);
	const U2 = mod(X2 * Z1Z1, p);
	const S1 = mod(Y1 * Z2 * Z2Z2, p);
	const S2 = mod(Y2 * Z1 * Z1Z1, p);
	if (U1 === U2) return S1 === S2 ? jDouble(P) : null;
	const H = mod(U2 - U1, p);
	const R = mod(S2 - S1, p);
	const HH = mod(H * H, p);
	const HHH = mod(H * HH, p);
	const V = mod(U1 * HH, p);
	const X3 = mod(R * R - HHH - 2n * V, p);
	const Y3 = mod(R * (V - X3) - S1 * HHH, p);
	const Z3 = mod(Z1 * Z2 * H, p);
	return [X3, Y3, Z3];
}

function jMul(k, P) {
	let R = null;
	let A = P;
	while (k > 0n) {
		if (k & 1n) R = jAdd(R, A);
		A = jDouble(A);
		k >>= 1n;
	}
	return R;
}

function toAffine(P) {
	if (!P) return null;
	const { p } = P256;
	const zInv = modInv(P[2], p);
	const zInv2 = mod(zInv * zInv, p);
	return { x: mod(P[0] * zInv2, p), y: mod(P[1] * zInv2 * zInv, p) };
}

const big = (hex) => BigInt('0x' + hex);
const hex256 = (n) => n.toString(16).padStart(64, '0');

/** Cek apakah Q(x, y) memenuhi y² ≡ x³ − 3x + b (mod p) */
export function isPointOnCurve(xHex, yHex) {
	const { p, a, b } = P256;
	const x = big(xHex);
	const y = big(yHex);
	return mod(y * y, p) === mod(x * x * x + a * x + b, p);
}

/**
 * Hitung ulang langkah verifikasi ECDSA secara transparan (BigInt):
 *   w = s⁻¹ mod n, u1 = e·w mod n, u2 = r·w mod n, R = u1·G + u2·Q, v = x_R mod n
 * Fungsi ini EDUKATIF; jangan gunakan untuk keputusan keamanan.
 */
export function computeVerificationTrace(eHex, rHex, sHex, qxHex, qyHex) {
	const { n, Gx, Gy } = P256;
	const e = mod(big(eHex), n);
	const r = big(rHex);
	const s = big(sHex);
	const rangeOk = r > 0n && r < n && s > 0n && s < n;
	const onCurve = isPointOnCurve(qxHex, qyHex);
	if (!rangeOk) return { rangeOk, onCurve, error: 'r atau s di luar rentang [1, n−1].' };

	const w = modInv(s, n);
	const u1 = mod(e * w, n);
	const u2 = mod(r * w, n);
	const R = toAffine(jAdd(jMul(u1, [Gx, Gy, 1n]), jMul(u2, [big(qxHex), big(qyHex), 1n])));
	if (!R) return { rangeOk, onCurve, error: 'R adalah titik di tak hingga (O).' };
	const v = mod(R.x, n);

	return {
		rangeOk,
		onCurve,
		e: hex256(e),
		w: hex256(w),
		u1: hex256(u1),
		u2: hex256(u2),
		Rx: hex256(R.x),
		Ry: hex256(R.y),
		v: hex256(v),
		r: hex256(r),
		match: v === r
	};
}
