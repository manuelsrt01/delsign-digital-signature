<script>
	import { formatBytes } from '$lib/utils.js';

	let {
		accept = '',
		label = 'Pilih berkas',
		hint = '',
		file = null,
		onfile = () => {},
		compact = false,
		icon = '📄'
	} = $props();

	let dragging = $state(false);
	/** @type {HTMLInputElement} */
	let input;

	function handle(files) {
		const f = files?.[0];
		if (f) onfile(f);
	}
</script>

<div
	role="button"
	tabindex="0"
	class="group relative flex cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed text-center transition
	{compact ? 'px-3 py-4' : 'px-4 py-8'}
	{dragging ? 'border-indigo-500 bg-indigo-50' : file ? 'border-emerald-400 bg-emerald-50/50' : 'border-slate-300 bg-slate-50 hover:border-indigo-400 hover:bg-indigo-50/40'}"
	onclick={() => input.click()}
	onkeydown={(e) => (e.key === 'Enter' || e.key === ' ') && input.click()}
	ondragover={(e) => {
		e.preventDefault();
		dragging = true;
	}}
	ondragleave={() => (dragging = false)}
	ondrop={(e) => {
		e.preventDefault();
		dragging = false;
		handle(e.dataTransfer?.files);
	}}
>
	<input
		bind:this={input}
		type="file"
		class="hidden"
		{accept}
		onchange={(e) => {
			handle(e.currentTarget.files);
			e.currentTarget.value = '';
		}}
	/>
	<div class="{compact ? 'text-2xl' : 'text-4xl'} mb-1">{file ? '✅' : icon}</div>
	{#if file}
		<div class="max-w-full truncate text-sm font-semibold text-slate-800">{file.name}</div>
		<div class="text-xs text-slate-500">{formatBytes(file.size)} · {file.type || 'tipe tidak diketahui'} · klik untuk ganti</div>
	{:else}
		<div class="text-sm font-semibold text-slate-700">{label}</div>
		<div class="text-xs text-slate-500">Seret & lepas atau klik untuk memilih{hint ? ` · ${hint}` : ''}</div>
	{/if}
</div>
