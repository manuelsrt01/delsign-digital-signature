/**
 * Uji unit modul kriptografi (Node.js ≥ 20, memakai globalThis.crypto.subtle).
 *   npm run test:crypto
 */
import assert from 'node:assert/strict';
import {
	generateECDSAKeyPair,
	generateKeyFingerprint,
	hashDocument,
	signDocument,
	verifyDocument,
	calculateAvalancheEffect,
	importPrivateKey,
	importPublicKey,
	publicKeyToJwk,
	computeVerificationTrace,
	isPointOnCurve
} from '../src/lib/crypto.js';

let passed = 0;
const test = async (name, fn) => {
	await fn();
	passed++;
	console.log('  ✔', name);
};

const enc = new TextEncoder();
const doc = enc.encode('Sertifikat Seminar Nasional 2026 - Budi Santoso').buffer;
const docTampered = enc.encode('Sertifikat Seminar Nasional 2026 - Budi Santoso ').buffer;
const binary = new Uint8Array(4096).map((_, i) => (i * 31 + 7) & 0xff).buffer;

const alice = await generateECDSAKeyPair();
const mallory = await generateECDSAKeyPair();

await test('Pasangan kunci P-256 & format ekspor', async () => {
	assert.equal(alice.publicKeyJwk.crv, 'P-256');
	assert.ok(alice.privateKeyJwk.d);
	assert.equal(alice.publicKeyJwk.d, undefined);
	assert.match(alice.privateKeyPem, /^-----BEGIN PRIVATE KEY-----/);
	assert.match(alice.publicKeyPem, /^-----BEGIN PUBLIC KEY-----/);
	assert.match(alice.fingerprint, /^[0-9A-F]{4}(:[0-9A-F]{4}){3}$/);
	assert.ok(isPointOnCurve(alice.publicKeyCoords.x, alice.publicKeyCoords.y));
});

await test('Fingerprint deterministik', async () => {
	assert.equal(await generateKeyFingerprint(alice.publicKeyJwk), alice.fingerprint);
	assert.notEqual(alice.fingerprint, mallory.fingerprint);
});

await test('hashDocument menghasilkan 64 hex', async () => {
	const h = await hashDocument(enc.encode('abc'));
	assert.equal(h.hex, 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
	assert.equal(h.bytes.length, 32);
});

await test('Import PEM ↔ JWK', async () => {
	const fromPem = await importPrivateKey(alice.privateKeyPem);
	assert.deepEqual(fromPem.publicKeyJwk, alice.publicKeyJwk);
	await importPublicKey(alice.publicKeyPem);
	assert.deepEqual(await publicKeyToJwk(alice.publicKeyPem), alice.publicKeyJwk);
	await assert.rejects(importPublicKey(alice.privateKeyPem));
	await assert.rejects(importPrivateKey(alice.publicKeyJwk));
});

await test('Skenario 1 — Normal (JWK & PEM, teks & biner)', async () => {
	const sig = await signDocument(doc, alice.privateKeyJwk, { signerName: 'Alice', fileName: 'a.txt' });
	assert.equal(sig.signature.r.length, 64);
	assert.equal(sig.signature.s.length, 64);
	const v1 = await verifyDocument(doc, sig, alice.publicKeyJwk);
	assert.equal(v1.isValid, true);
	assert.equal(v1.fingerprintMatch, true);
	const v2 = await verifyDocument(doc, JSON.stringify(sig), alice.publicKeyPem);
	assert.equal(v2.isValid, true);

	const sigBin = await signDocument(binary, alice.privateKeyPem, { fileName: 'scan.png' });
	assert.equal((await verifyDocument(binary, sigBin, alice.publicKeyPem)).isValid, true);
	const trace = computeVerificationTrace(v1.recomputedHashHex, v1.signatureR, v1.signatureS, v1.publicKeyCoords.x, v1.publicKeyCoords.y);
	assert.equal(trace.match, true, 'v == r (BigInt trace)');
});

await test('Skenario 2 — Manipulasi dokumen', async () => {
	const sig = await signDocument(doc, alice.privateKeyJwk, {});
	const v = await verifyDocument(docTampered, sig, alice.publicKeyJwk);
	assert.equal(v.isValid, false);
	assert.equal(v.fingerprintMatch, true);
	const av = calculateAvalancheEffect(sig.referenceHashHex, v.recomputedHashHex);
	assert.ok(av.percentage > 30 && av.percentage < 70, `avalanche ${av.percentage}%`);
	// 1 byte di memori
	const mem = new Uint8Array(binary.slice(0));
	const sigBin = await signDocument(mem.buffer, alice.privateKeyJwk, {});
	mem[100] ^= 0x01;
	assert.equal((await verifyDocument(mem.buffer, sigBin, alice.publicKeyJwk)).isValid, false);
	// referenceHashHex dipalsukan tidak berpengaruh
	const forged = { ...sig, referenceHashHex: v.recomputedHashHex };
	assert.equal((await verifyDocument(docTampered, forged, alice.publicKeyJwk)).isValid, false);
});

await test('Skenario 3 — Pemalsuan identitas', async () => {
	const fake = await signDocument(doc, mallory.privateKeyJwk, { signerName: 'Biro Administrasi Akademik (BAA)' });
	const v = await verifyDocument(doc, fake, alice.publicKeyJwk);
	assert.equal(v.isValid, false);
	assert.equal(v.fingerprintMatch, false);
	const trace = computeVerificationTrace(v.recomputedHashHex, v.signatureR, v.signatureS, v.publicKeyCoords.x, v.publicKeyCoords.y);
	assert.equal(trace.match, false);
});

await test('Avalanche hash identik = 0%', async () => {
	const h = (await hashDocument(doc)).hex;
	assert.deepEqual(
		{ ...calculateAvalancheEffect(h, h), bitDiff: undefined },
		{ changedBits: 0, totalBits: 256, percentage: 0, bitDiff: undefined }
	);
});

console.log(`\n${passed} uji lolos.`);
