import adapterAuto from '@sveltejs/adapter-auto';
import adapterVercel from '@sveltejs/adapter-vercel';
import { vitePreprocess } from '@sveltejs/vite-plugin-svelte';

// Gunakan adapter-vercel saat deploy di Vercel (Linux), dan adapter-auto saat build lokal di Windows
// agar tidak terkena kendala izin symlink Windows (EPERM symlink).
const isVercel = Boolean(process.env.VERCEL);

/** @type {import('@sveltejs/kit').Config} */
const config = {
	preprocess: vitePreprocess(),
	kit: {
		adapter: isVercel ? adapterVercel({ runtime: 'nodejs22.x' }) : adapterAuto()
	}
};

export default config;
