<script>
	/**
	 * Identicon SVG deterministik (grid simetris 5×5) dari fingerprint / koordinat x.
	 * Kunci publik berbeda → pola & warna berbeda, sehingga kunci palsu mudah dikenali.
	 */
	let { seed = '', size = 48, title = '' } = $props();

	/** Ekspansi seed → 32 byte deterministik (FNV-1a + xorshift32) */
	function seedBytes(str) {
		let h = 0x811c9dc5;
		for (let i = 0; i < str.length; i++) {
			h ^= str.charCodeAt(i);
			h = Math.imul(h, 0x01000193) >>> 0;
		}
		const out = [];
		let x = h || 0x9e3779b9;
		for (let i = 0; i < 32; i++) {
			x ^= x << 13;
			x >>>= 0;
			x ^= x >>> 17;
			x ^= x << 5;
			x >>>= 0;
			out.push(x & 0xff);
		}
		return out;
	}

	const model = $derived.by(() => {
		const bytes = seedBytes(String(seed || 'empty'));
		const hue = Math.round(((bytes[0] << 8) | bytes[1]) % 360);
		const hue2 = (hue + 140 + (bytes[2] % 60)) % 360;
		const fg = `hsl(${hue} 70% 45%)`;
		const accent = `hsl(${hue2} 75% 55%)`;
		const bg = `hsl(${hue} 60% 95%)`;
		const cells = [];
		for (let row = 0; row < 5; row++) {
			for (let col = 0; col < 3; col++) {
				const b = bytes[3 + row * 3 + col];
				if (b % 2 === 0) {
					const color = b % 7 === 0 ? accent : fg;
					cells.push({ x: col, y: row, color });
					if (col < 2) cells.push({ x: 4 - col, y: row, color });
				}
			}
		}
		return { fg, bg, cells };
	});
</script>

<svg
	width={size}
	height={size}
	viewBox="0 0 6 6"
	role="img"
	aria-label={title || `Identicon ${seed}`}
	class="shrink-0 rounded-lg ring-1 ring-slate-200"
	shape-rendering="crispEdges"
>
	<title>{title || seed}</title>
	<rect width="6" height="6" fill={model.bg} />
	{#each model.cells as c (c.x + '-' + c.y)}
		<rect x={c.x + 0.5} y={c.y + 0.5} width="1" height="1" fill={c.color} />
	{/each}
</svg>
