<script>
	import { hashDocument, importPrivateKey, signDocument, generateKeyFingerprint, base64UrlToHex } from '$lib/crypto.js';
	import { session, setXray } from '$lib/session.svelte.js';
	import { downloadJson, formatBytes, formatDate } from '$lib/utils.js';
	import FileDrop from '../FileDrop.svelte';
	import KeyIdenticon from '../KeyIdenticon.svelte';

	let docFile = $state.raw(null);
	let docBuffer = $state.raw(null);
	let docHash = $state.raw(null);

	let keyFile = $state.raw(null);
	/** input mentah untuk signDocument (JWK objek / teks PEM) */
	let keyInput = $state.raw(null);
	let keyInfo = $state.raw(null); // { fingerprint, source, publicKeyJwk }

	let signerName = $state('');
	let signerRole = $state('');

	let signing = $state(false);
	let error = $state('');
	let signature = $state.raw(null);

	const ACCEPT_DOC = '.pdf,.docx,.doc,.png,.jpg,.jpeg,.txt,application/pdf,image/*,text/plain';

	function pushXray(extra = {}) {
		setXray(2, {
			stage: 'sign',
			hashHex: docHash?.hex || '',
			hashBase64: docHash?.base64 || '',
			qx: keyInfo ? base64UrlToHex(keyInfo.publicKeyJwk.x) : '',
			qy: keyInfo ? base64UrlToHex(keyInfo.publicKeyJwk.y) : '',
			fingerprint: keyInfo?.fingerprint || '',
			source: docFile ? `Dokumen "${docFile.name}"` : '',
			...extra
		});
	}

	async function onDoc(file) {
		error = '';
		signature = null;
		docFile = file;
		docBuffer = await file.arrayBuffer();
		docHash = await hashDocument(docBuffer);
		pushXray();
	}

	async function loadKey(input, source) {
		error = '';
		signature = null;
		try {
			const { publicKeyJwk } = await importPrivateKey(input);
			keyInput = input;
			keyInfo = { fingerprint: await generateKeyFingerprint(publicKeyJwk), source, publicKeyJwk };
			pushXray();
		} catch (e) {
			keyInput = null;
			keyInfo = null;
			error = e.message;
		}
	}

	async function onKeyFile(file) {
		keyFile = file;
		await loadKey(await file.text(), `File: ${file.name}`);
	}

	async function useSessionKey() {
		const kp = session.keyPair;
		if (!kp) return;
		keyFile = null;
		signerName = kp.ownerName;
		signerRole = kp.role;
		await loadKey($state.snapshot(kp.privateKeyJwk), `Sesi Tab 1 (${kp.ownerName})`);
	}

	async function sign() {
		error = '';
		if (!docBuffer) return (error = 'Unggah dokumen terlebih dahulu.');
		if (!keyInput) return (error = 'Muat kunci privat terlebih dahulu.');
		signing = true;
		try {
			const sig = await signDocument(docBuffer, keyInput, {
				signerName: signerName.trim() || session.keyPair?.ownerName || 'Tanpa Nama',
				signerRole: signerRole.trim() || '-',
				fileName: docFile.name,
				fileSize: docFile.size
			});
			signature = sig;
			// simpan hash asli di state sesi
			session.lastSigned = { file: docFile, buffer: docBuffer.slice(0), signature: sig, hashBase64: docHash.base64 };
			pushXray({ r: sig.signature.r, s: sig.signature.s, verifyResult: null });
		} catch (e) {
			error = e.message;
		} finally {
			signing = false;
		}
	}
</script>

<div class="space-y-6">
	<section class="card">
		<h2 class="text-lg font-bold text-slate-900">✍️ Penandatanganan Dokumen <span class="text-sm font-medium text-slate-500">(Sisi Alice / Penerbit)</span></h2>
		<p class="mt-1 text-sm text-slate-500">
			Dokumen di-hash dengan SHA-256 lalu ditandatangani dengan <code class="rounded bg-slate-100 px-1">crypto.subtle.sign(ECDSA, SHA-256)</code>.
			Hasilnya berupa <i>detached signature</i> (.sig.json) — dokumen asli tidak diubah.
		</p>

		<div class="mt-5 grid gap-5 lg:grid-cols-2">
			<div>
				<div class="label">1 · Dokumen</div>
				<FileDrop accept={ACCEPT_DOC} label="Unggah dokumen (PDF, DOCX, PNG/JPG, TXT)" file={docFile} onfile={onDoc} />
				{#if docHash}
					<div class="mt-2 rounded-lg bg-slate-900 p-2 font-mono text-[11px] text-violet-200">
						<span class="text-slate-500">SHA-256:</span> <span class="hex">{docHash.hex}</span>
					</div>
				{/if}
			</div>

			<div>
				<div class="label">2 · Kunci Privat Penandatangan</div>
				<FileDrop accept=".jwk,.json,.pem" label="Unggah Private Key (.jwk / .pem)" icon="🔒" file={keyFile} onfile={onKeyFile} compact />
				<button class="btn btn-outline mt-2 w-full" onclick={useSessionKey} disabled={!session.keyPair}>
					⚡ Gunakan Kunci Privat dari Sesi Tab 1
					{#if !session.keyPair}<span class="text-xs font-normal">(belum ada)</span>{/if}
				</button>
				{#if keyInfo}
					<div class="mt-2 flex items-center gap-3 rounded-lg border border-rose-200 bg-rose-50 p-2">
						<KeyIdenticon seed={keyInfo.fingerprint} size={40} />
						<div class="min-w-0 text-xs">
							<div class="font-semibold text-rose-800">Kunci privat dimuat ✓</div>
							<div class="font-mono text-slate-700">{keyInfo.fingerprint}</div>
							<div class="truncate text-slate-500">{keyInfo.source}</div>
						</div>
					</div>
				{/if}
				<div class="mt-3 grid grid-cols-2 gap-2">
					<div>
						<label class="label" for="sg-name">Nama</label>
						<input id="sg-name" class="input" bind:value={signerName} placeholder={session.keyPair?.ownerName || 'Nama penandatangan'} />
					</div>
					<div>
						<label class="label" for="sg-role">Peran</label>
						<input id="sg-role" class="input" bind:value={signerRole} placeholder={session.keyPair?.role || 'Jabatan'} />
					</div>
				</div>
			</div>
		</div>

		<button class="btn btn-primary mt-5 w-full py-3 text-base" onclick={sign} disabled={signing || !docBuffer || !keyInput}>
			{signing ? '⏳ Menandatangani…' : '🔏 Hitung Hash & Tandatangani Dokumen'}
		</button>
		{#if error}
			<div class="mt-3 rounded-lg bg-rose-50 px-3 py-2 text-sm text-rose-700 ring-1 ring-rose-200">⚠️ {error}</div>
		{/if}
	</section>

	{#if signature}
		<section class="card border-emerald-300 bg-emerald-50/40">
			<div class="flex flex-wrap items-start justify-between gap-3">
				<div>
					<h3 class="font-bold text-emerald-800">✅ Dokumen berhasil ditandatangani</h3>
					<p class="text-xs text-slate-600">
						{signature.fileName} · {formatBytes(signature.fileSize)} · {formatDate(signature.timestamp)}
					</p>
				</div>
				<button
					class="btn bg-emerald-600 text-white hover:bg-emerald-700"
					onclick={() => downloadJson(`${signature.fileName}.sig.json`, signature)}
				>
					⬇ Unduh Berkas Tanda Tangan (.sig.json)
				</button>
			</div>
			<div class="mt-4 grid gap-3 text-xs sm:grid-cols-2">
				<div><span class="label">Penandatangan</span>{signature.signerName} — {signature.signerRole}</div>
				<div><span class="label">Algoritma</span><span class="font-mono">{signature.algorithm}</span></div>
				<div class="sm:col-span-2"><span class="label">referenceHashHex (hash asli)</span><span class="hex font-mono text-slate-700">{signature.referenceHashHex}</span></div>
				<div><span class="label">r</span><span class="hex font-mono text-amber-700">{signature.signature.r}</span></div>
				<div><span class="label">s</span><span class="hex font-mono text-orange-700">{signature.signature.s}</span></div>
			</div>
			<details class="mt-4">
				<summary class="cursor-pointer text-xs font-semibold text-slate-600">Lihat isi JSON lengkap</summary>
				<pre class="mt-2 max-h-72 overflow-auto rounded-lg bg-slate-900 p-3 text-[11px] text-slate-200">{JSON.stringify(signature, null, 2)}</pre>
			</details>
			<div class="mt-4 flex justify-end">
				<button class="btn btn-outline" onclick={() => (session.tab = 3)}>Lanjut ke Verifikasi →</button>
			</div>
		</section>
	{/if}
</div>
