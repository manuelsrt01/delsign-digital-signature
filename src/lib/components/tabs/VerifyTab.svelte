<script>
	import { verifyDocument, parseSignatureFile, publicKeyToJwk, generateKeyFingerprint, base64UrlToHex, hashDocument } from '$lib/crypto.js';
	import { session, setXray } from '$lib/session.svelte.js';
	import { formatBytes, formatDate } from '$lib/utils.js';
	import FileDrop from '../FileDrop.svelte';
	import KeyIdenticon from '../KeyIdenticon.svelte';
	import AvalancheMeter from '../AvalancheMeter.svelte';

	// (1) Dokumen
	let docFile = $state.raw(null);
	let originalBuffer = $state.raw(null);
	let workingBuffer = $state.raw(null);
	let tamperInfo = $state.raw(null);

	// (2) Tanda tangan
	let sigFile = $state.raw(null);
	let sigObj = $state.raw(null);

	// (3) Kunci publik
	let keyMode = $state('directory'); // 'directory' | 'file'
	let selectedFp = $state('');
	let dropdownOpen = $state(false);
	let pubFile = $state.raw(null);
	let pubFileText = $state('');
	let pubFileInfo = $state.raw(null); // { jwk, fingerprint }

	let verifying = $state(false);
	let error = $state('');
	let result = $state.raw(null);

	const ACCEPT_DOC = '.pdf,.docx,.doc,.png,.jpg,.jpeg,.txt,application/pdf,image/*,text/plain';

	const selectedEntry = $derived(session.directory.find((k) => k.fingerprint === selectedFp) || null);
	const claimedEntry = $derived(sigObj ? session.directory.find((k) => k.fingerprint === sigObj.keyFingerprint) : null);
	const publicKeyInput = $derived(
		keyMode === 'directory' ? (selectedEntry ? $state.snapshot(selectedEntry.publicKeyJwk) : null) : pubFileText || null
	);
	const canVerify = $derived(!!workingBuffer && !!sigObj && !!publicKeyInput);

	const diagnosis = $derived.by(() => {
		if (!result || result.isValid) return null;
		const items = [];
		const hashChanged = result.referenceHashHex && result.referenceHashHex !== result.recomputedHashHex;
		if (!result.fingerprintMatch) {
			items.push({
				icon: '🎭',
				title: 'Kunci publik tidak cocok (indikasi pemalsuan identitas)',
				text: `Tanda tangan dibuat oleh kunci ber-fingerprint ${result.signatureFingerprint || '(tidak diketahui)'}, sedangkan kunci publik yang dipilih ber-fingerprint ${result.usedFingerprint}. Titik R = u₁G + u₂Q menghasilkan v ≠ r.`
			});
		}
		if (hashChanged) {
			items.push({
				icon: '🧨',
				title: 'Integritas dokumen berubah',
				text: 'Hash SHA-256 dokumen saat ini berbeda dari hash saat ditandatangani. Nilai e berubah sehingga u₁ dan titik R berubah, dan v ≠ r.'
			});
		}
		if (!items.length) {
			items.push({
				icon: '🧬',
				title: 'Nilai tanda tangan (r, s) dimodifikasi atau rusak',
				text: 'Kunci publik dan hash dokumen konsisten dengan metadata, tetapi persamaan verifikasi ECDSA gagal — komponen r/s di berkas tanda tangan telah diubah.'
			});
		}
		return items;
	});

	function pushXray() {
		if (!result) {
			setXray(3, { stage: 'verify', source: docFile ? `Dokumen "${docFile.name}"` : '' });
			return;
		}
		setXray(3, {
			stage: 'verify',
			hashHex: result.recomputedHashHex,
			hashBase64: result.recomputedHashBase64,
			r: result.signatureR,
			s: result.signatureS,
			qx: result.publicKeyCoords.x,
			qy: result.publicKeyCoords.y,
			fingerprint: result.usedFingerprint,
			verifyResult: result.isValid,
			source: `${docFile?.name || 'dokumen'}${tamperInfo ? ' (DIMODIFIKASI di memori)' : ''}`
		});
	}

	async function onDoc(file) {
		error = '';
		result = null;
		tamperInfo = null;
		docFile = file;
		originalBuffer = await file.arrayBuffer();
		workingBuffer = originalBuffer.slice(0);
		const h = await hashDocument(workingBuffer);
		setXray(3, { stage: 'verify', hashHex: h.hex, hashBase64: h.base64, source: `Dokumen "${file.name}"` });
	}

	async function onSig(file) {
		error = '';
		result = null;
		sigFile = file;
		try {
			sigObj = parseSignatureFile(await file.text());
		} catch (e) {
			sigObj = null;
			error = e.message;
		}
	}

	async function onPubFile(file) {
		error = '';
		result = null;
		pubFile = file;
		try {
			const text = await file.text();
			const jwk = await publicKeyToJwk(text);
			pubFileText = text;
			pubFileInfo = { jwk, fingerprint: await generateKeyFingerprint(jwk) };
		} catch (e) {
			pubFileText = '';
			pubFileInfo = null;
			error = e.message;
		}
	}

	function useFromSession() {
		const ls = session.lastSigned;
		if (!ls) return;
		error = '';
		result = null;
		tamperInfo = null;
		docFile = ls.file;
		originalBuffer = ls.buffer.slice(0);
		workingBuffer = ls.buffer.slice(0);
		sigFile = { name: `${ls.signature.fileName}.sig.json`, size: JSON.stringify(ls.signature).length, type: 'application/json' };
		sigObj = ls.signature;
	}

	async function verify() {
		error = '';
		if (!canVerify) return (error = 'Lengkapi dokumen, berkas tanda tangan, dan kunci publik.');
		verifying = true;
		try {
			result = await verifyDocument(workingBuffer, sigObj, publicKeyInput);
			pushXray();
		} catch (e) {
			result = null;
			error = e.message;
		} finally {
			verifying = false;
		}
	}

	async function tamper() {
		if (!originalBuffer) return;
		const bytes = new Uint8Array(originalBuffer.slice(0));
		if (bytes.length === 0) return (error = 'Dokumen kosong — tidak ada byte untuk diubah.');
		const offset = Math.floor(bytes.length / 2);
		const before = bytes[offset];
		bytes[offset] = before ^ 0x01; // balik 1 bit terendah pada 1 byte
		workingBuffer = bytes.buffer;
		tamperInfo = { offset, before, after: bytes[offset] };
		if (canVerify) await verify();
		else {
			const h = await hashDocument(workingBuffer);
			setXray(3, { stage: 'verify', hashHex: h.hex, hashBase64: h.base64, source: `${docFile.name} (DIMODIFIKASI di memori)` });
		}
	}

	async function restore() {
		workingBuffer = originalBuffer.slice(0);
		tamperInfo = null;
		if (canVerify) await verify();
	}

	const hex2 = (b) => '0x' + b.toString(16).padStart(2, '0').toUpperCase();
	const printable = (b) => (b >= 32 && b < 127 ? `'${String.fromCharCode(b)}'` : '·');
</script>

<div class="space-y-6">
	<section class="card">
		<div class="flex flex-wrap items-start justify-between gap-3">
			<div>
				<h2 class="text-lg font-bold text-slate-900">🛡️ Verifikasi Dokumen <span class="text-sm font-medium text-slate-500">(Sisi Bob / Verifikator)</span></h2>
				<p class="mt-1 text-sm text-slate-500">
					Hash dokumen dihitung ulang secara independen, lalu <code class="rounded bg-slate-100 px-1">crypto.subtle.verify</code> memeriksa persamaan
					ECDSA <b>v = r</b> menggunakan kunci publik penerbit.
				</p>
			</div>
			<button class="btn btn-outline" onclick={useFromSession} disabled={!session.lastSigned}>⚡ Gunakan Dokumen & Tanda Tangan dari Tab 2</button>
		</div>

		<div class="mt-5 grid gap-5 lg:grid-cols-3">
			<!-- 1 -->
			<div>
				<div class="label">1 · Unggah Dokumen</div>
				<FileDrop accept={ACCEPT_DOC} label="Dokumen yang akan diverifikasi" file={docFile} onfile={onDoc} compact />
				{#if originalBuffer}
					<div class="mt-2 rounded-lg border border-amber-300 bg-amber-50 p-2 text-xs">
						<div class="font-semibold text-amber-800">🧪 Tamper Playground</div>
						{#if tamperInfo}
							<div class="mt-1 font-mono text-[11px] text-amber-900">
								Byte #{tamperInfo.offset}: {hex2(tamperInfo.before)} {printable(tamperInfo.before)} → {hex2(tamperInfo.after)}
								{printable(tamperInfo.after)}
							</div>
							<button class="btn btn-outline mt-2 w-full !py-1 text-xs" onclick={restore}>↩ Pulihkan Dokumen Asli</button>
						{:else}
							<button class="btn mt-2 w-full bg-amber-500 !py-1.5 text-xs text-white hover:bg-amber-600" onclick={tamper}>
								💥 Simulasi Ubah 1 Byte di Memori
							</button>
						{/if}
					</div>
				{/if}
			</div>

			<!-- 2 -->
			<div>
				<div class="label">2 · Unggah File Tanda Tangan</div>
				<FileDrop accept=".json,.sig,.sig.json,application/json" label="Berkas .sig.json / .json / .sig" icon="🧾" file={sigFile} onfile={onSig} compact />
				{#if sigObj}
					<div class="mt-2 space-y-0.5 rounded-lg bg-slate-50 p-2 text-xs ring-1 ring-slate-200">
						<div><span class="text-slate-500">Diklaim oleh:</span> <b>{sigObj.signerName}</b> ({sigObj.signerRole})</div>
						<div><span class="text-slate-500">Berkas asli:</span> {sigObj.fileName} · {formatBytes(sigObj.fileSize)}</div>
						<div class="flex items-center gap-1.5">
							<span class="text-slate-500">Fingerprint:</span>
							<KeyIdenticon seed={sigObj.keyFingerprint} size={18} />
							<span class="font-mono">{sigObj.keyFingerprint}</span>
						</div>
						<div class="text-[11px] {claimedEntry ? 'text-emerald-700' : 'text-amber-700'}">
							{claimedEntry ? `✓ Fingerprint terdaftar sebagai "${claimedEntry.ownerName}"` : '⚠ Fingerprint ini tidak terdaftar di direktori publik'}
						</div>
					</div>
				{/if}
			</div>

			<!-- 3 -->
			<div>
				<div class="label">3 · Kunci Publik Penerbit</div>
				<div class="mb-2 grid grid-cols-2 rounded-lg bg-slate-100 p-1 text-xs font-semibold">
					<button class="rounded-md py-1.5 {keyMode === 'directory' ? 'bg-white shadow text-indigo-700' : 'text-slate-500'}" onclick={() => ((keyMode = 'directory'), (result = null))}>
						Direktori Publik
					</button>
					<button class="rounded-md py-1.5 {keyMode === 'file' ? 'bg-white shadow text-indigo-700' : 'text-slate-500'}" onclick={() => ((keyMode = 'file'), (result = null))}>
						Unggah Manual
					</button>
				</div>

				{#if keyMode === 'directory'}
					<div class="relative">
						<button
							class="input flex items-center gap-2 text-left"
							aria-haspopup="listbox"
							aria-expanded={dropdownOpen}
							onclick={() => (dropdownOpen = !dropdownOpen)}
						>
							{#if selectedEntry}
								<KeyIdenticon seed={selectedEntry.fingerprint} size={30} />
								<span class="min-w-0 flex-1">
									<span class="block truncate font-semibold">{selectedEntry.ownerName}</span>
									<span class="block font-mono text-[11px] text-slate-500">{selectedEntry.fingerprint}</span>
								</span>
							{:else}
								<span class="flex-1 py-1.5 text-slate-400">— Pilih kunci publik —</span>
							{/if}
							<span class="text-slate-400">▾</span>
						</button>
						{#if dropdownOpen}
							<ul class="absolute z-20 mt-1 max-h-72 w-full overflow-auto rounded-lg border border-slate-200 bg-white py-1 shadow-xl" role="listbox">
								{#each session.directory as k (k.fingerprint)}
									<li>
										<button
											role="option"
											aria-selected={k.fingerprint === selectedFp}
											class="flex w-full items-center gap-2 px-3 py-2 text-left hover:bg-indigo-50 {k.fingerprint === selectedFp ? 'bg-indigo-50' : ''}"
											onclick={() => {
												selectedFp = k.fingerprint;
												dropdownOpen = false;
												result = null;
											}}
										>
											<KeyIdenticon seed={k.fingerprint} size={30} />
											<span class="min-w-0 flex-1">
												<span class="block truncate text-sm font-semibold text-slate-800">{k.ownerName}</span>
												<span class="block font-mono text-[11px] text-slate-500">{k.fingerprint} · {k.role}</span>
											</span>
										</button>
									</li>
								{:else}
									<li class="px-3 py-2 text-sm text-slate-400">Direktori kosong.</li>
								{/each}
							</ul>
						{/if}
					</div>
					{#if claimedEntry && claimedEntry.fingerprint !== selectedFp}
						<button class="mt-2 text-xs font-semibold text-indigo-600 hover:underline" onclick={() => ((selectedFp = claimedEntry.fingerprint), (result = null))}>
							Pilih "{claimedEntry.ownerName}" (sesuai fingerprint di tanda tangan)
						</button>
					{/if}
				{:else}
					<FileDrop accept=".jwk,.json,.pem" label="Public Key (.jwk / .pem)" icon="🌐" file={pubFile} onfile={onPubFile} compact />
					{#if pubFileInfo}
						<div class="mt-2 flex items-center gap-2 rounded-lg bg-sky-50 p-2 text-xs ring-1 ring-sky-200">
							<KeyIdenticon seed={pubFileInfo.fingerprint} size={30} />
							<div class="min-w-0">
								<div class="font-mono font-semibold">{pubFileInfo.fingerprint}</div>
								<div class="hex text-[10px] text-slate-500">x: {base64UrlToHex(pubFileInfo.jwk.x).slice(0, 24)}…</div>
							</div>
						</div>
					{/if}
				{/if}
				<p class="mt-2 text-[11px] text-slate-400">
					Catatan: kunci publik yang tertanam di berkas tanda tangan sengaja <b>tidak</b> dipakai — penyerang dapat menyisipkan kuncinya sendiri.
				</p>
			</div>
		</div>

		<button class="btn btn-primary mt-5 w-full py-3 text-base" onclick={verify} disabled={verifying || !canVerify}>
			{verifying ? '⏳ Memverifikasi…' : '🔍 Verifikasi Keaslian Dokumen'}
		</button>
		{#if error}
			<div class="mt-3 rounded-lg bg-rose-50 px-3 py-2 text-sm text-rose-700 ring-1 ring-rose-200">⚠️ {error}</div>
		{/if}
	</section>

	{#if result}
		{#if result.isValid}
			<section class="rounded-2xl border-2 border-emerald-400 bg-gradient-to-br from-emerald-50 to-green-100 p-6 shadow-lg">
				<div class="flex items-center gap-4">
					<div class="flex h-16 w-16 shrink-0 items-center justify-center rounded-full bg-emerald-500 text-4xl text-white shadow">✓</div>
					<div>
						<h3 class="text-2xl font-black text-emerald-800">VALID: Dokumen Asli & Utuh</h3>
						<p class="text-sm text-emerald-700">crypto.subtle.verify() = true · koordinat v == r cocok</p>
					</div>
				</div>
				<div class="mt-5 grid gap-3 text-sm sm:grid-cols-2">
					<div class="rounded-lg bg-white/70 p-3">
						<div class="label">Penandatangan</div>
						<div class="font-semibold">{result.signatureMeta.signerName}</div>
						<div class="text-xs text-slate-500">{result.signatureMeta.signerRole}</div>
					</div>
					<div class="rounded-lg bg-white/70 p-3">
						<div class="label">Timestamp Penandatanganan</div>
						<div class="font-semibold">{formatDate(result.signatureMeta.timestamp)}</div>
						<div class="font-mono text-xs text-slate-500">{result.signatureMeta.timestamp}</div>
					</div>
					<div class="flex items-center gap-3 rounded-lg bg-white/70 p-3">
						<KeyIdenticon seed={result.usedFingerprint} size={40} />
						<div>
							<div class="label">Kunci Publik Pemverifikasi</div>
							<div class="font-mono text-sm font-semibold">{result.usedFingerprint}</div>
							<div class="text-xs {result.fingerprintMatch ? 'text-emerald-700' : 'text-amber-700'}">
								{result.fingerprintMatch ? '✓ cocok dengan fingerprint di tanda tangan' : '⚠ berbeda dari metadata'}
							</div>
						</div>
					</div>
					<div class="rounded-lg bg-white/70 p-3">
						<div class="label">Status Koordinat (v == r)</div>
						<div class="font-semibold text-emerald-700">✓ x(u₁G + u₂Q) mod n = r</div>
						<div class="hex font-mono text-[10px] text-slate-500">r = {result.signatureR}</div>
					</div>
				</div>
			</section>
		{:else}
			<section class="rounded-2xl border-2 border-rose-400 bg-gradient-to-br from-rose-50 to-red-100 p-6 shadow-lg">
				<div class="flex items-center gap-4">
					<div class="flex h-16 w-16 shrink-0 items-center justify-center rounded-full bg-rose-600 text-4xl text-white shadow">✗</div>
					<div>
						<h3 class="text-2xl font-black text-rose-800">TIDAK VALID: Dokumen Telah Dimodifikasi / Tanda Tangan Palsu</h3>
						<p class="text-sm text-rose-700">crypto.subtle.verify() = false · v ≠ r</p>
					</div>
				</div>
				<div class="mt-5 space-y-3">
					<div class="label !text-rose-700">Diagnosis Penyebab</div>
					{#each diagnosis as d}
						<div class="flex gap-3 rounded-lg bg-white/80 p-3">
							<div class="text-2xl">{d.icon}</div>
							<div>
								<div class="font-semibold text-rose-900">{d.title}</div>
								<div class="text-sm text-slate-600">{d.text}</div>
							</div>
						</div>
					{/each}
					<div class="grid gap-3 sm:grid-cols-2">
						<div class="flex items-center gap-3 rounded-lg bg-white/80 p-3">
							<KeyIdenticon seed={result.signatureFingerprint || 'unknown'} size={40} />
							<div class="text-xs">
								<div class="label">Kunci penandatangan (dari .sig)</div>
								<div class="font-mono font-semibold">{result.signatureFingerprint || '-'}</div>
								<div class="text-slate-500">Diklaim: {result.signatureMeta.signerName}</div>
							</div>
						</div>
						<div class="flex items-center gap-3 rounded-lg bg-white/80 p-3">
							<KeyIdenticon seed={result.usedFingerprint} size={40} />
							<div class="text-xs">
								<div class="label">Kunci publik yang dipakai</div>
								<div class="font-mono font-semibold">{result.usedFingerprint}</div>
								<div class={result.fingerprintMatch ? 'text-emerald-700' : 'text-rose-700'}>
									{result.fingerprintMatch ? '✓ cocok' : '✗ tidak cocok'}
								</div>
							</div>
						</div>
					</div>
				</div>
			</section>
		{/if}

		{#if result.referenceHashHex && (!result.isValid || tamperInfo)}
			<AvalancheMeter referenceHash={result.referenceHashHex} currentHash={result.recomputedHashHex} />
		{/if}
	{/if}
</div>
