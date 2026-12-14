/**
 * Uji End-to-End (E2E) terhadap server dev SvelteKit (npm run dev):
 * 1. GET / (SSR halaman utama tanpa error)
 * 2. GET /api/keys (2 seed valid BAA & Panitia Seminar Nasional)
 * 3. Penolakan POST /api/keys bila mengandung kunci privat (field "d" atau PEM PRIVATE KEY) -> HTTP 400
 * 4. Publikasi kunci publik baru dari Tab 1 -> POST /api/keys (HTTP 201) + verifikasi tersimpan di GET /api/keys
 * 5. Tab 2 Sign (JWK & PEM, teks & file biner) -> Tab 3 Verify (Skenario 1 VALID, Skenario 2 Tamper 1-byte TIDAK VALID + Avalanche ~50%, Skenario 3 Pemalsuan Identitas TIDAK VALID)
 */
import assert from 'node:assert/strict';
import { readFile, writeFile } from 'node:fs/promises';
import {
	generateECDSAKeyPair,
	signDocument,
	verifyDocument,
	calculateAvalancheEffect,
	publicKeyToJwk
} from '../src/lib/crypto.js';

import { spawn } from 'node:child_process';

const BASE = process.env.BASE_URL || 'http://127.0.0.1:5173';
const DATA_PATH = 'data/public-keys.json';
const originalData = await readFile(DATA_PATH, 'utf8');

let serverProc = null;
async function ensureServer() {
	try {
		const r = await fetch(`${BASE}/api/keys`);
		if (r.ok) return;
	} catch {}
	serverProc = spawn(process.execPath, ['node_modules/vite/bin/vite.js', 'dev', '--host', '127.0.0.1', '--port', '5173'], {
		stdio: ['ignore', 'pipe', 'pipe']
	});
	serverProc.stdout.on('data', (d) => process.stdout.write(d));
	serverProc.stderr.on('data', (d) => process.stderr.write(d));
	for (let i = 0; i < 40; i++) {
		await new Promise((r) => setTimeout(r, 500));
		try {
			const res = await fetch(`${BASE}/api/keys`);
			if (res.ok) return;
		} catch {}
	}
	throw new Error('Server dev gagal siap dalam 20 detik');
}

await ensureServer();

try {
	// 1. Halaman utama SSR
	const homeRes = await fetch(`${BASE}/`);
	assert.equal(homeRes.status, 200, 'GET / harus 200');
	const html = await homeRes.text();
	assert.ok(html.includes('Del') && html.includes('Sign'), 'HTML harus memuat header DelSign');
	assert.ok(html.includes('NIST P-256'), 'HTML harus memuat badge NIST P-256');
	console.log('  ✔ GET / berhasil dirender tanpa error');

	// 2. GET /api/keys (2 seed awal)
	const listRes = await fetch(`${BASE}/api/keys`);
	assert.equal(listRes.status, 200);
	const listJson = await listRes.json();
	assert.ok(Array.isArray(listJson.keys) && listJson.keys.length >= 2);
	const baa = listJson.keys.find((k) => k.ownerName.includes('BAA'));
	const semnas = listJson.keys.find((k) => k.ownerName.includes('Panitia Seminar Nasional'));
	assert.ok(baa && semnas, 'Kedua seed BAA & Panitia Seminar Nasional harus tersedia');
	console.log('  ✔ GET /api/keys mengembalikan seed BAA & Panitia Seminar Nasional');

	// 3. Validasi keamanan POST /api/keys: tolak field "d" (kunci privat)
	const alice = await generateECDSAKeyPair();
	const leakRes = await fetch(`${BASE}/api/keys`, {
		method: 'POST',
		headers: { 'content-type': 'application/json' },
		body: JSON.stringify({
			ownerName: 'Alice Leak Test',
			role: 'Tester',
			fingerprint: alice.fingerprint,
			publicKeyJwk: alice.privateKeyJwk // sengaja kirim privateKeyJwk yang punya field "d"
		})
	});
	assert.equal(leakRes.status, 400, 'Server WAJIB menolak payload dengan field "d" (HTTP 400)');
	console.log('  ✔ POST /api/keys menolak payload yang mengandung kunci privat (HTTP 400)');

	// 4. Publikasikan kunci publik resmi Alice (Tab 1 -> Direktori Publik)
	const pubRes = await fetch(`${BASE}/api/keys`, {
		method: 'POST',
		headers: { 'content-type': 'application/json' },
		body: JSON.stringify({
			ownerName: 'Dr. Alice, M.Kom.',
			role: 'Dekan Fakultas Informatika',
			fingerprint: alice.fingerprint,
			publicKeyJwk: alice.publicKeyJwk,
			extraIgnoredField: 'harus-dibuang'
		})
	});
	assert.equal(pubRes.status, 201, 'Publikasi kunci publik valid harus HTTP 201');
	const pubJson = await pubRes.json();
	assert.equal(pubJson.key.extraIgnoredField, undefined, 'Hanya field whitelist yang boleh disimpan');
	assert.equal(pubJson.key.fingerprint, alice.fingerprint);
	console.log('  ✔ POST /api/keys menyimpan kunci publik baru dengan field whitelist ketat');

	// 5. Alur Tab 2 -> Tab 3 (File Biner PDF-like + PEM & JWK)
	const pdfBytes = new Uint8Array(2048);
	const header = new TextEncoder().encode('%PDF-1.7\nSertifikat Akademik Resmi - NIM 11S24001\n');
	pdfBytes.set(header, 0);
	for (let i = header.length; i < pdfBytes.length; i++) pdfBytes[i] = (i * 73 + 19) & 0xff;

	const sigJson = await signDocument(pdfBytes.buffer, alice.privateKeyPem, {
		signerName: 'Dr. Alice, M.Kom.',
		signerRole: 'Dekan Fakultas Informatika',
		fileName: 'sertifikat-11S24001.pdf',
		fileSize: pdfBytes.byteLength
	});

	// Ambil kunci publik Alice dari direktori server (seperti dropdown Tab 3)
	const dirAfter = await (await fetch(`${BASE}/api/keys`)).json();
	const aliceFromDir = dirAfter.keys.find((k) => k.fingerprint === alice.fingerprint);
	assert.ok(aliceFromDir, 'Kunci Alice harus muncul di direktori');

	// Skenario 1: Normal (JWK dari direktori & PEM manual)
	const vValidDir = await verifyDocument(pdfBytes.buffer, sigJson, aliceFromDir.publicKeyJwk);
	assert.equal(vValidDir.isValid, true);
	assert.equal(vValidDir.fingerprintMatch, true);

	const pemRoundtripJwk = await publicKeyToJwk(alice.publicKeyPem);
	assert.deepEqual(pemRoundtripJwk, alice.publicKeyJwk);
	const vValidPem = await verifyDocument(pdfBytes.buffer, sigJson, alice.publicKeyPem);
	assert.equal(vValidPem.isValid, true);
	console.log('  ✔ Skenario 1 (Normal - Biner + Direktori JWK & Manual PEM) => VALID');

	// Skenario 2: Tamper 1 byte di memori
	const tampered = new Uint8Array(pdfBytes);
	tampered[1024] ^= 0x01;
	const vTampered = await verifyDocument(tampered.buffer, sigJson, aliceFromDir.publicKeyJwk);
	assert.equal(vTampered.isValid, false);
	const av = calculateAvalancheEffect(sigJson.referenceHashHex, vTampered.recomputedHashHex);
	assert.ok(av.percentage > 35 && av.percentage < 65, `Avalanche effect harus ~50% (aktual: ${av.percentage}%)`);
	console.log(`  ✔ Skenario 2 (Tamper 1 Byte di Memori) => TIDAK VALID (Avalanche: ${av.changedBits}/256 bit = ${av.percentage}%)`);

	// Skenario 3: Pemalsuan Identitas (ditandatangani Mallory, diverifikasi terhadap kunci resmi BAA dari direktori)
	const mallory = await generateECDSAKeyPair();
	const fakeSig = await signDocument(pdfBytes.buffer, mallory.privateKeyJwk, {
		signerName: baa.ownerName,
		signerRole: baa.role,
		fileName: 'transkrip-palsu.pdf',
		fileSize: pdfBytes.byteLength
	});
	const vForged = await verifyDocument(pdfBytes.buffer, fakeSig, baa.publicKeyJwk);
	assert.equal(vForged.isValid, false);
	assert.equal(vForged.fingerprintMatch, false);
	console.log('  ✔ Skenario 3 (Pemalsuan Identitas terhadap kunci BAA) => TIDAK VALID');

	console.log('\nSemua pengujian E2E berhasil!');
} finally {
	if (serverProc) serverProc.kill();
	// Kembalikan data/public-keys.json ke kondisi seed bersih
	await writeFile(DATA_PATH, originalData, 'utf8');
}
