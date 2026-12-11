<script>
	import { computeVerificationTrace } from '$lib/crypto.js';
	import KeyIdenticon from './KeyIdenticon.svelte';

	let {
		stage = 'idle',
		hashHex = '',
		hashBase64 = '',
		r = '',
		s = '',
		qx = '',
		qy = '',
		fingerprint = '',
		verifyResult = null,
		source = ''
	} = $props();

	const is64 = (v) => /^[0-9a-f]{64}$/i.test(v || '');

	const trace = $derived.by(() => {
		if (!(is64(hashHex) && is64(r) && is64(s) && is64(qx) && is64(qy))) return null;
		try {
			return computeVerificationTrace(hashHex, r, s, qx, qy);
		} catch (e) {
			return { error: e.message };
		}
	});

	const stageLabel = $derived(
		{ idle: 'Menunggu operasi', keygen: 'Pembangkitan Kunci', sign: 'Penandatanganan', verify: 'Verifikasi' }[stage] || stage
	);
	const short = (h) => (h ? `${h.slice(0, 10)}…${h.slice(-8)}` : '—');
</script>

<aside class="overflow-hidden rounded-2xl border border-slate-800 bg-slate-950 font-mono text-slate-300 shadow-xl">
	<header class="flex items-center justify-between border-b border-slate-800 bg-slate-900 px-4 py-3">
		<div class="flex items-center gap-2">
			<span class="relative flex h-2.5 w-2.5">
				<span class="absolute inline-flex h-full w-full animate-ping rounded-full bg-cyan-400 opacity-60"></span>
				<span class="relative inline-flex h-2.5 w-2.5 rounded-full bg-cyan-400"></span>
			</span>
			<h3 class="text-sm font-bold tracking-wider text-cyan-300">CRYPTO X-RAY</h3>
		</div>
		<span class="rounded bg-slate-800 px-2 py-0.5 text-[10px] text-slate-400 uppercase">{stageLabel}</span>
	</header>

	<div class="space-y-4 p-4 text-[11px] leading-relaxed">
		{#if source}
			<div class="text-[10px] text-slate-500">Sumber data: <span class="text-slate-300">{source}</span></div>
		{/if}

		<!-- e -->
		<section>
			<div class="mb-1 flex items-center justify-between">
				<span class="font-bold text-violet-300">① Message Digest SHA-256 (e)</span>
				<span class="text-[10px] text-slate-600">256-bit</span>
			</div>
			<div class="rounded-lg border border-slate-800 bg-slate-900 p-2">
				<div class="text-[9px] text-slate-500 uppercase">HEX</div>
				<div class="hex text-violet-200">{hashHex || '—'}</div>
				<div class="mt-1.5 text-[9px] text-slate-500 uppercase">Base64</div>
				<div class="hex text-violet-300/80">{hashBase64 || '—'}</div>
			</div>
		</section>

		<!-- r, s -->
		<section>
			<div class="mb-1 font-bold text-amber-300">② Komponen Tanda Tangan ECDSA (r, s)</div>
			<div class="grid gap-2">
				<div class="rounded-lg border border-amber-900/50 bg-amber-950/30 p-2">
					<div class="text-[9px] text-amber-500/80 uppercase">r = x(k·G) mod n</div>
					<div class="hex text-amber-200">{r || '—'}</div>
				</div>
				<div class="rounded-lg border border-orange-900/50 bg-orange-950/30 p-2">
					<div class="text-[9px] text-orange-500/80 uppercase">s = k⁻¹(e + r·d) mod n</div>
					<div class="hex text-orange-200">{s || '—'}</div>
				</div>
			</div>
		</section>

		<!-- Q -->
		<section>
			<div class="mb-1 flex items-center justify-between">
				<span class="font-bold text-emerald-300">③ Kunci Publik Q(x, y) — NIST P-256</span>
				{#if fingerprint}<KeyIdenticon seed={fingerprint} size={22} />{/if}
			</div>
			<div class="rounded-lg border border-emerald-900/50 bg-emerald-950/20 p-2">
				<div class="text-[9px] text-emerald-500/80 uppercase">x</div>
				<div class="hex text-emerald-200">{qx || '—'}</div>
				<div class="mt-1.5 text-[9px] text-emerald-500/80 uppercase">y</div>
				<div class="hex text-emerald-200">{qy || '—'}</div>
				{#if fingerprint}
					<div class="mt-1.5 text-[10px] text-slate-400">Fingerprint: <span class="text-emerald-300">{fingerprint}</span></div>
				{/if}
				{#if trace && !trace.error}
					<div class="mt-1 text-[10px] {trace.onCurve ? 'text-emerald-400' : 'text-rose-400'}">
						{trace.onCurve ? '✓' : '✗'} y² ≡ x³ − 3x + b (mod p) — titik {trace.onCurve ? 'berada' : 'TIDAK berada'} pada kurva
					</div>
				{/if}
			</div>
		</section>

		<!-- Diagram verifikasi -->
		<section>
			<div class="mb-1 font-bold text-cyan-300">④ Alur Verifikasi Matematis (bukan dekripsi)</div>
			<ol class="relative space-y-2 border-l border-slate-800 pl-4">
				<li>
					<div class="text-slate-400">w = s⁻¹ mod n</div>
					<div class="hex text-slate-500">{trace?.w ? short(trace.w) : '—'}</div>
				</li>
				<li>
					<div class="text-slate-400">u₁ = e · s⁻¹ mod n</div>
					<div class="hex text-slate-500">{trace?.u1 ? short(trace.u1) : '—'}</div>
				</li>
				<li>
					<div class="text-slate-400">u₂ = r · s⁻¹ mod n</div>
					<div class="hex text-slate-500">{trace?.u2 ? short(trace.u2) : '—'}</div>
				</li>
				<li>
					<div class="text-slate-400">R = u₁·G + u₂·Q <span class="text-slate-600">(penjumlahan titik kurva)</span></div>
					<div class="hex text-slate-500">x_R = {trace?.Rx ? short(trace.Rx) : '—'}</div>
				</li>
				<li>
					<div class="text-slate-400">v = x_R mod n &nbsp;⟶&nbsp; v ≟ r</div>
					{#if trace?.v}
						<div class="mt-1 grid gap-1">
							<div class="hex"><span class="text-slate-500">v =</span> <span class={trace.match ? 'text-emerald-300' : 'text-rose-300'}>{trace.v}</span></div>
							<div class="hex"><span class="text-slate-500">r =</span> <span class="text-amber-200">{trace.r}</span></div>
						</div>
						<div class="mt-1 font-bold {trace.match ? 'text-emerald-400' : 'text-rose-400'}">
							{trace.match ? '✓ v == r — koordinat cocok' : '✗ v ≠ r — koordinat tidak cocok'}
						</div>
					{:else if trace?.error}
						<div class="text-rose-400">{trace.error}</div>
					{:else}
						<div class="text-slate-600">—</div>
					{/if}
				</li>
			</ol>
			<p class="mt-2 text-[10px] text-slate-500">
				Jejak di atas dihitung ulang dengan BigInt hanya untuk edukasi. Keputusan resmi berasal dari
				<span class="text-slate-300">crypto.subtle.verify()</span>.
			</p>
		</section>

		<!-- Status -->
		<section
			class="rounded-xl border p-3 text-center text-xs font-bold tracking-wide
			{verifyResult === true
				? 'border-emerald-700 bg-emerald-950/60 text-emerald-300'
				: verifyResult === false
					? 'border-rose-700 bg-rose-950/60 text-rose-300'
					: 'border-slate-800 bg-slate-900 text-slate-500'}"
		>
			crypto.subtle.verify() ⟶
			{verifyResult === true ? 'true (VALID)' : verifyResult === false ? 'false (TIDAK VALID)' : 'belum dijalankan'}
		</section>
	</div>
</aside>
