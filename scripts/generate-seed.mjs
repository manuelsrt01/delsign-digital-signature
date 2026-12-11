/**
 * Membangkitkan 2 pasangan kunci ECDSA P-256 asli untuk data seed
 * direktori kunci publik. HANYA kunci publik yang disimpan.
 *   node scripts/generate-seed.mjs
 */
import { writeFileSync, mkdirSync } from 'node:fs';
import { generateECDSAKeyPair } from '../src/lib/crypto.js';

const owners = [
	{ id: 'seed-baa', ownerName: 'Biro Administrasi Akademik (BAA)', role: 'Penerbit Transkrip & Ijazah' },
	{ id: 'seed-semnas', ownerName: 'Panitia Seminar Nasional', role: 'Penerbit Sertifikat Seminar' }
];

const records = [];
for (const o of owners) {
	const kp = await generateECDSAKeyPair();
	records.push({
		id: o.id,
		ownerName: o.ownerName,
		role: o.role,
		fingerprint: kp.fingerprint,
		publicKeyJwk: kp.publicKeyJwk,
		createdAt: '2026-01-05T08:00:00.000Z'
	});
}

mkdirSync('data', { recursive: true });
writeFileSync('data/public-keys.json', JSON.stringify(records, null, '\t') + '\n');
writeFileSync(
	'src/lib/server/seed-keys.js',
	`// Dihasilkan oleh scripts/generate-seed.mjs — kunci publik ECDSA P-256 asli (tanpa kunci privat).\n` +
		`export const SEED_KEYS = ${JSON.stringify(records, null, '\t')};\n`
);
console.log(records);
