// Small UI helpers shared by the views.

export function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, (c) => (
    { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]
  ));
}

export function relativeTime(iso) {
  if (!iso) return '';
  const diff = new Date(iso).getTime() - Date.now();
  const abs = Math.abs(diff);
  const units = [['day', 864e5], ['hour', 36e5], ['minute', 6e4]];
  const [unit, ms] = units.find(([, m]) => abs >= m) || ['minute', 6e4];
  const n = Math.max(1, Math.round(abs / ms));
  const label = `${n} ${unit}${n === 1 ? '' : 's'}`;
  return diff >= 0 ? `in ${label}` : `${label} ago`;
}

export function statusChip(status) {
  const label = { open: 'Open', draft: 'Draft', closed: 'Closed' }[status] || status;
  return `<span class="chip chip-${esc(status)}">${label}</span>`;
}

export function errorMessage(err) {
  return err && err.message ? err.message : 'Something went wrong. Try again.';
}

// Copy from a click handler; falls back to selecting a textarea.
export async function copyText(text, fallbackEl) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    if (fallbackEl) {
      fallbackEl.hidden = false;
      fallbackEl.value = text;
      fallbackEl.select();
    }
    return false;
  }
}

export function plural(n, word) {
  return `${n} ${word}${n === 1 ? '' : 's'}`;
}
