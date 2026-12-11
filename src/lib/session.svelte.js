/**
 * State sesi bersama antar-tab (hanya di memori browser).
 * Kunci privat di sini tidak pernah dikirim ke server.
 */
import { fetchDirectory } from './keyDirectory.js';

const emptyXray = () => ({
	stage: 'idle',
	hashHex: '',
	hashBase64: '',
	r: '',
	s: '',
	qx: '',
	qy: '',
	fingerprint: '',
	verifyResult: null,
	source: ''
});

export const session = $state({
	tab: 1,
	signerName: '',
	signerRole: '',
	/** hasil generateECDSAKeyPair() */
	keyPair: null,
	/** direktori kunci publik gabungan (server ∪ localStorage) */
	directory: [],
	storage: '',
	online: false,
	directoryLoading: false,
	/** hasil penandatanganan terakhir di Tab 2: { file, buffer, signature, hashBase64 } */
	lastSigned: null,
	xray: { 1: emptyXray(), 2: emptyXray(), 3: emptyXray() }
});

export function setXray(tab, patch) {
	session.xray[tab] = { ...emptyXray(), ...patch };
}

export async function refreshDirectory() {
	session.directoryLoading = true;
	try {
		const { keys, storage, online } = await fetchDirectory();
		session.directory = keys;
		session.storage = storage;
		session.online = online;
	} finally {
		session.directoryLoading = false;
	}
}
