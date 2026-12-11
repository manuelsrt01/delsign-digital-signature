<script>
	import { calculateAvalancheEffect } from '$lib/crypto.js';

	let { referenceHash = '', currentHash = '' } = $props();

	const ready = $derived(/^[0-9a-f]{64}$/i.test(referenceHash) && /^[0-9a-f]{64}$/i.test(currentHash));
	const result = $derived(ready ? calculateAvalancheEffect(referenceHash, currentHash) : null);
	const chars = $derived(
		ready
			? [...referenceHash.toLowerCase()].map((c, i) => ({ a: c, b: currentHash[i].toLowerCase(), diff: c !== currentHash[i].toLowerCase() }))
			: []
	);
	const diffChars = $derived(chars.filter((c) => c.diff).length);
	const inIdeal = $derived(result && result.percentage >= 40 && result.percentage <= 60);
</script>

{#if ready && result}
	<div class="rounded-2xl border border-slate-700 bg-slate-900 p-5 text-slate-200">
		<div class="mb-3 flex flex-wrap items-baseline justify-between gap-2">
			<h4 class="text-sm font-bold tracking-wide text-amber-300 uppercase">⚡ Avalanche Meter (SHA-256)</h4>
			<span class="font-mono text-xs text-slate-400">Hamming distance = {result.changedBits} / {result.totalBits} bit</span>
		</div>

		<div class="flex items-end gap-3">
			<span class="font-mono text-4xl font-black {result.percentage === 0 ? 'text-emerald-400' : 'text-amber-300'}">
				{result.percentage.toFixed(2)}%
			</span>
			<span class="pb-1 text-xs text-slate-400">bit berubah</span>
		</div>

		<!-- Progress bar dengan zona ideal -->
		<div class="relative mt-3 h-6 w-full overflow-hidden rounded-full bg-slate-800 ring-1 ring-slate-700">
			<div class="absolute inset-y-0 left-[40%] w-[20%] bg-emerald-500/20" title="Zona ideal ≈ 50%"></div>
			<div class="absolute inset-y-0 left-1/2 w-0.5 bg-emerald-400"></div>
			<div
				class="absolute inset-y-0 left-0 rounded-full bg-gradient-to-r from-amber-500 via-orange-500 to-rose-500 transition-all duration-700"
				style="width: {result.percentage}%"
			></div>
		</div>
		<div class="mt-1 flex justify-between font-mono text-[10px] text-slate-500">
			<span>0%</span><span>25%</span><span class="text-emerald-400">50% (ideal)</span><span>75%</span><span>100%</span>
		</div>

		<p class="mt-3 text-xs leading-relaxed text-slate-400">
			{#if result.percentage === 0}
				Hash identik — dokumen tidak berubah secara bit.
			{:else if inIdeal}
				✅ Perubahan berada di zona ideal (~50%). Ini membuktikan <b class="text-slate-200">efek avalanche</b>: modifikasi sekecil 1 byte/spasi
				mengubah sekitar separuh bit digest, sehingga tanda tangan lama tidak lagi cocok.
			{:else}
				Perubahan {result.percentage}% — tetap menunjukkan digest yang sama sekali berbeda.
			{/if}
		</p>

		<!-- Perbandingan karakter hex -->
		<div class="mt-4 space-y-2 font-mono text-[11px] leading-5">
			<div>
				<div class="mb-0.5 text-[10px] tracking-wider text-slate-500 uppercase">Hash referensi (saat ditandatangani)</div>
				<div class="hex rounded-lg bg-slate-950 p-2">
					{#each chars as c, i (i)}<span class={c.diff ? 'rounded-sm bg-emerald-500/25 text-emerald-300' : 'text-slate-500'}>{c.a}</span>{/each}
				</div>
			</div>
			<div>
				<div class="mb-0.5 text-[10px] tracking-wider text-slate-500 uppercase">Hash dihitung ulang (dokumen saat ini)</div>
				<div class="hex rounded-lg bg-slate-950 p-2">
					{#each chars as c, i (i)}<span class={c.diff ? 'rounded-sm bg-rose-500/30 text-rose-300' : 'text-slate-500'}>{c.b}</span>{/each}
				</div>
			</div>
			<div class="text-[10px] text-slate-500">{diffChars} dari 64 karakter hex berbeda.</div>
		</div>

		<!-- Peta 256 bit -->
		<div class="mt-4">
			<div class="mb-1 text-[10px] tracking-wider text-slate-500 uppercase">Peta 256 bit (merah = bit terbalik)</div>
			<div class="grid grid-cols-32 gap-[2px]" style="grid-template-columns: repeat(32, minmax(0, 1fr));">
				{#each result.bitDiff as flipped, i (i)}
					<div class="aspect-square rounded-[1px] {flipped ? 'bg-rose-500' : 'bg-slate-700'}"></div>
				{/each}
			</div>
		</div>
	</div>
{:else}
	<div class="rounded-2xl border border-dashed border-slate-300 p-4 text-center text-xs text-slate-500">
		Avalanche Meter membutuhkan hash referensi & hash dokumen saat ini.
	</div>
{/if}
