/** Utilitas browser (unduh berkas, baca berkas, format) */

export function downloadFile(filename, content, mime = 'application/octet-stream') {
	const blob = content instanceof Blob ? content : new Blob([content], { type: mime });
	const url = URL.createObjectURL(blob);
	const a = document.createElement('a');
	a.href = url;
	a.download = filename;
	document.body.appendChild(a);
	a.click();
	a.remove();
	setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export const downloadJson = (filename, obj) =>
	downloadFile(filename, JSON.stringify(obj, null, 2), 'application/json');

/** @param {File} file */
export const readAsArrayBuffer = (file) => file.arrayBuffer();
/** @param {File} file */
export const readAsText = (file) => file.text();

export function formatBytes(n) {
	if (n == null || isNaN(n)) return '-';
	if (n < 1024) return `${n} B`;
	if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
	return `${(n / 1024 / 1024).toFixed(2)} MB`;
}

export function formatDate(iso) {
	if (!iso) return '-';
	try {
		return new Date(iso).toLocaleString('id-ID', { dateStyle: 'medium', timeStyle: 'medium' });
	} catch {
		return iso;
	}
}

export function slugify(s) {
	return (
		String(s || 'kunci')
			.toLowerCase()
			.replace(/[^a-z0-9]+/g, '-')
			.replace(/^-+|-+$/g, '')
			.slice(0, 40) || 'kunci'
	);
}
