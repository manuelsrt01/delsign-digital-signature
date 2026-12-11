<script>
	import { onMount } from 'svelte';
	import { session, refreshDirectory } from '$lib/session.svelte.js';
	import CryptoXRayPanel from '$lib/components/CryptoXRayPanel.svelte';
	import KeyPairTab from '$lib/components/tabs/KeyPairTab.svelte';
	import SignTab from '$lib/components/tabs/SignTab.svelte';
	import VerifyTab from '$lib/components/tabs/VerifyTab.svelte';

	let cryptoSupported = $state(true);

	onMount(() => {
		cryptoSupported = !!(window.crypto && window.crypto.subtle);
		refreshDirectory();
	});

	const tabs = [
		{ id: 1, icon: '🔑', title: 'Manajemen Kunci', sub: 'Key Pair Generator' },
		{ id: 2, icon: '✍️', title: 'Tandatangani', sub: 'Sisi Alice / Penerbit' },
		{ id: 3, icon: '🛡️', title: 'Verifikasi', sub: 'Sisi Bob / Verifikator' }
	];

	const x = $derived(session.xray[session.tab]);
</script>

<div class="min-h-screen bg-gradient-to-b from-slate-100 via-slate-50 to-white">
	<header class="border-b border-slate-800 bg-slate-950 text-white">
		<div class="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-4 py-5 sm:px-6">
			<div class="flex items-center gap-3">
				<img src="/favicon.svg" alt="" class="h-11 w-11" />
				<div>
					<h1 class="text-2xl font-black tracking-tight">Del<span class="text-indigo-400">Sign</span></h1>
					<p class="text-xs text-slate-400">Sistem Tanda Tangan Digital & Validasi Dokumen Akademik / Sertifikat Digital</p>
				</div>
			</div>
			<span class="rounded-full border border-indigo-500/40 bg-indigo-500/10 px-3 py-1.5 font-mono text-[11px] font-semibold text-indigo-200">
				Client-Side Web Crypto API • NIST P-256 • SHA-256
			</span>
		</div>
	</header>

	{#if !cryptoSupported}
		<div class="bg-rose-600 px-4 py-2 text-center text-sm text-white">
			Web Crypto API tidak tersedia. Buka aplikasi melalui HTTPS atau http://localhost dengan browser modern.
		</div>
	{/if}

	<nav class="sticky top-0 z-30 border-b border-slate-200 bg-white/90 backdrop-blur">
		<div class="mx-auto flex max-w-7xl gap-1 overflow-x-auto px-4 sm:px-6" role="tablist">
			{#each tabs as t (t.id)}
				<button
					role="tab"
					aria-selected={session.tab === t.id}
					class="flex shrink-0 items-center gap-2 border-b-2 px-4 py-3 text-left transition
					{session.tab === t.id ? 'border-indigo-600 text-indigo-700' : 'border-transparent text-slate-500 hover:text-slate-800'}"
					onclick={() => (session.tab = t.id)}
				>
					<span class="flex h-7 w-7 items-center justify-center rounded-full text-sm {session.tab === t.id ? 'bg-indigo-100' : 'bg-slate-100'}">{t.icon}</span>
					<span>
						<span class="block text-sm font-bold">{t.id}. {t.title}</span>
						<span class="block text-[11px] text-slate-400">{t.sub}</span>
					</span>
				</button>
			{/each}
		</div>
	</nav>

	<main class="mx-auto grid max-w-7xl gap-6 px-4 py-6 sm:px-6 lg:grid-cols-[minmax(0,1fr)_400px]">
		<div class="min-w-0">
			<!-- Semua tab tetap ter-mount agar state tiap tab tidak hilang saat berpindah -->
			<div hidden={session.tab !== 1}><KeyPairTab /></div>
			<div hidden={session.tab !== 2}><SignTab /></div>
			<div hidden={session.tab !== 3}><VerifyTab /></div>
		</div>
		<div class="lg:sticky lg:top-20 lg:self-start">
			<CryptoXRayPanel {...x} />
		</div>
	</main>

	<footer class="border-t border-slate-200 py-6 text-center text-xs text-slate-500">
		DelSign · ECDSA P-256 / SHA-256 via <code>window.crypto.subtle</code> · Kunci privat tidak pernah meninggalkan browser Anda.
	</footer>
</div>
