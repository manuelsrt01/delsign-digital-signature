<script>
	import { generateECDSAKeyPair } from '$lib/crypto.js';
	import { publishPublicKey } from '$lib/keyDirectory.js';
	import { session, setXray, refreshDirectory } from '$lib/session.svelte.js';
	import { downloadFile, downloadJson, slugify, formatDate } from '$lib/utils.js';
	import KeyIdenticon from '../KeyIdenticon.svelte';

	let generating = $state(false);
	let publishing = $state(false);
	let message = $state(null); // { type, text }

	const kp = $derived(session.keyPair);
	const slug = $derived(slugify(kp?.ownerName || session.signerName));
	const published = $derived(kp && session.directory.some((k) => k.fingerprint === kp.fingerprint));

	async function generate() {
		message = null;
		if (!session.signerName.trim()) {
			message = { type: 'error', text: 'Isi Nama Penandatangan terlebih dahulu.' };
			return;
		}
		generating = true;
		try {
			const result = await generateECDSAKeyPair();
			session.keyPair = { ...result, ownerName: session.signerName.trim(), role: session.signerRole.trim() || '-' };
			setXray(1, {
				stage: 'keygen',
				qx: result.publicKeyCoords.x,
				qy: result.publicKeyCoords.y,
				fingerprint: result.fingerprint,
				source: `Pasangan kunci baru milik ${session.signerName.trim()}`
			});
			message = { type: 'success', text: 'Pasangan kunci ECDSA P-256 berhasil dibangkitkan di browser Anda (CSPRNG).' };
		} catch (e) {
			message = { type: 'error', text: e.message };
		} finally {
			generating = false;
		}
	}

	async function publish() {
		if (!kp) return;
		publishing = true;
		message = null;
		try {
			const res = await publishPublicKey({
				ownerName: kp.ownerName,
				role: kp.role,
				fingerprint: kp.fingerprint,
				publicKeyJwk: kp.publicKeyJwk
			});
			await refreshDirectory();
			message = {
				type: 'success',
				text: res.duplicate
					? 'Kunci publik ini sudah terdaftar di direktori.'
					: res.server
						? 'Kunci publik dipublikasikan ke direktori (server + localStorage).'
						: 'Server tidak terjangkau — kunci publik disimpan di localStorage.'
			};
		} catch (e) {
			message = { type: 'error', text: e.message };
		} finally {
			publishing = false;
		}
	}
</script>

<div class="space-y-6">
	<section class="card">
		<h2 class="text-lg font-bold text-slate-900">🔑 Manajemen Pasangan Kunci</h2>
		<p class="mt-1 text-sm text-slate-500">
			Kunci dibangkitkan dengan <code class="rounded bg-slate-100 px-1">crypto.subtle.generateKey</code> (ECDSA, kurva NIST P-256) sepenuhnya di
			browser. Kunci privat tidak pernah meninggalkan perangkat Anda.
		</p>
		<div class="mt-4 grid gap-4 sm:grid-cols-2">
			<div>
				<label class="label" for="signer-name">Nama Penandatangan</label>
				<input id="signer-name" class="input" placeholder="mis. Dr. Siti Rahma, M.Kom." bind:value={session.signerName} />
			</div>
			<div>
				<label class="label" for="signer-role">Jabatan / Peran</label>
				<input id="signer-role" class="input" placeholder="mis. Kepala Biro Akademik" bind:value={session.signerRole} />
			</div>
		</div>
		<button class="btn btn-primary mt-4 w-full sm:w-auto" onclick={generate} disabled={generating}>
			{generating ? '⏳ Membangkitkan…' : '⚙️ Generate Pasangan Kunci ECDSA P-256'}
		</button>
		{#if message}
			<div
				class="mt-3 rounded-lg px-3 py-2 text-sm {message.type === 'error'
					? 'bg-rose-50 text-rose-700 ring-1 ring-rose-200'
					: 'bg-emerald-50 text-emerald-700 ring-1 ring-emerald-200'}"
			>
				{message.text}
			</div>
		{/if}
	</section>

	{#if kp}
		<div class="grid gap-5 lg:grid-cols-2">
			<!-- Kunci Privat -->
			<section class="rounded-2xl border-2 border-rose-300 bg-gradient-to-br from-rose-50 to-amber-50 p-5 shadow-sm">
				<div class="flex items-center justify-between">
					<h3 class="font-bold text-rose-800">🔒 Kunci Privat (d)</h3>
					<span class="rounded-full bg-rose-600 px-2.5 py-0.5 text-[10px] font-bold tracking-wide text-white">RAHASIA</span>
				</div>
				<div class="mt-3 rounded-lg border border-amber-300 bg-amber-100/70 p-3 text-xs text-amber-900">
					⚠️ <b>RAHASIA - Hanya Disimpan Lokal.</b> Siapa pun yang memiliki kunci ini dapat menandatangani dokumen atas nama
					<b>{kp.ownerName}</b>. Jangan pernah membagikan atau mengunggahnya ke server.
				</div>
				<div class="mt-3 text-xs text-slate-600">
					<div><span class="font-semibold">Pemilik:</span> {kp.ownerName} ({kp.role})</div>
					<div><span class="font-semibold">Format:</span> JWK (RFC 7517) & PEM PKCS#8</div>
					<div class="hex mt-2 rounded bg-white/70 p-2 font-mono text-[11px] text-slate-400 select-none">
						d = ●●●●●●●●●●●●●●●●●●●●●●●●●●●●●●●●●●●●●●●●●●● (disembunyikan)
					</div>
				</div>
				<div class="mt-4 flex flex-wrap gap-2">
					<button class="btn bg-rose-600 text-white hover:bg-rose-700" onclick={() => downloadJson(`${slug}-private.jwk`, kp.privateKeyJwk)}>
						⬇ Download Private Key (.jwk)
					</button>
					<button
						class="btn bg-amber-600 text-white hover:bg-amber-700"
						onclick={() => downloadFile(`${slug}-private.pem`, kp.privateKeyPem, 'application/x-pem-file')}
					>
						⬇ Download Private Key (.pem)
					</button>
				</div>
			</section>

			<!-- Kunci Publik -->
			<section class="rounded-2xl border-2 border-sky-300 bg-gradient-to-br from-sky-50 to-emerald-50 p-5 shadow-sm">
				<div class="flex items-center justify-between">
					<h3 class="font-bold text-sky-800">🌐 Kunci Publik Q(x, y)</h3>
					<span class="rounded-full bg-emerald-600 px-2.5 py-0.5 text-[10px] font-bold tracking-wide text-white">BOLEH DIBAGIKAN</span>
				</div>
				<div class="mt-3 flex items-center gap-4">
					<KeyIdenticon seed={kp.fingerprint} size={72} title="Identicon {kp.fingerprint}" />
					<div class="min-w-0">
						<div class="label !mb-0">Key Fingerprint</div>
						<div class="font-mono text-lg font-bold tracking-wider text-sky-900">{kp.fingerprint}</div>
						<div class="text-xs text-slate-500">SHA-256(JWK kanonikal)[0..8]</div>
					</div>
				</div>
				<div class="mt-3 space-y-1.5 text-[11px]">
					<div class="rounded bg-white/80 p-2"><span class="font-bold text-sky-700">x =</span> <span class="hex text-slate-700">{kp.publicKeyCoords.x}</span></div>
					<div class="rounded bg-white/80 p-2"><span class="font-bold text-sky-700">y =</span> <span class="hex text-slate-700">{kp.publicKeyCoords.y}</span></div>
				</div>
				<div class="mt-4 flex flex-wrap gap-2">
					<button class="btn bg-sky-600 text-white hover:bg-sky-700" onclick={() => downloadJson(`${slug}-public.jwk`, kp.publicKeyJwk)}>
						⬇ Download Public Key (.jwk)
					</button>
					<button
						class="btn bg-sky-700 text-white hover:bg-sky-800"
						onclick={() => downloadFile(`${slug}-public.pem`, kp.publicKeyPem, 'application/x-pem-file')}
					>
						⬇ Download Public Key (.pem)
					</button>
					<button class="btn bg-emerald-600 text-white hover:bg-emerald-700" onclick={publish} disabled={publishing || published}>
						{published ? '✓ Sudah Terdaftar di Direktori' : publishing ? '⏳ Mempublikasikan…' : '📢 Publikasikan ke Direktori Publik'}
					</button>
				</div>
			</section>
		</div>

		<div class="flex justify-end">
			<button class="btn btn-outline" onclick={() => (session.tab = 2)}>Lanjut ke Penandatanganan →</button>
		</div>
	{/if}

	<!-- Direktori -->
	<section class="card">
		<div class="flex flex-wrap items-center justify-between gap-2">
			<div>
				<h3 class="font-bold text-slate-900">📚 Direktori Kunci Publik Terdaftar</h3>
				<p class="text-xs text-slate-500">
					Sinkron dengan <code>/api/keys</code> + <code>localStorage</code>
					· penyimpanan server:
					<span class="font-semibold">{session.online ? (session.storage === 'memory' ? 'in-memory (serverless)' : 'file data/public-keys.json') : 'offline'}</span>
				</p>
			</div>
			<button class="btn btn-outline" onclick={refreshDirectory} disabled={session.directoryLoading}>
				{session.directoryLoading ? '⏳' : '🔄'} Muat Ulang
			</button>
		</div>
		<div class="mt-4 overflow-x-auto">
			<table class="w-full min-w-[640px] text-left text-sm">
				<thead class="border-b border-slate-200 text-xs text-slate-500 uppercase">
					<tr>
						<th class="py-2 pr-3">Identicon</th>
						<th class="py-2 pr-3">Pemilik</th>
						<th class="py-2 pr-3">Peran</th>
						<th class="py-2 pr-3">Fingerprint</th>
						<th class="py-2 pr-3">Terdaftar</th>
						<th class="py-2">Sumber</th>
					</tr>
				</thead>
				<tbody>
					{#each session.directory as k (k.fingerprint)}
						<tr class="border-b border-slate-100 last:border-0 {kp?.fingerprint === k.fingerprint ? 'bg-emerald-50' : ''}">
							<td class="py-2 pr-3"><KeyIdenticon seed={k.fingerprint} size={36} /></td>
							<td class="py-2 pr-3 font-semibold text-slate-800">{k.ownerName}</td>
							<td class="py-2 pr-3 text-slate-600">{k.role}</td>
							<td class="py-2 pr-3 font-mono text-xs text-slate-700">{k.fingerprint}</td>
							<td class="py-2 pr-3 text-xs text-slate-500">{formatDate(k.createdAt)}</td>
							<td class="py-2">
								<span class="rounded-full px-2 py-0.5 text-[10px] font-semibold {k.source === 'local' ? 'bg-amber-100 text-amber-700' : 'bg-slate-100 text-slate-600'}">
									{k.source}
								</span>
							</td>
						</tr>
					{:else}
						<tr><td colspan="6" class="py-6 text-center text-slate-400">{session.directoryLoading ? 'Memuat…' : 'Belum ada kunci terdaftar.'}</td></tr>
					{/each}
				</tbody>
			</table>
		</div>
	</section>
</div>
