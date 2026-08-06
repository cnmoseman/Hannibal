// Shared clipboard helper — one copy path for the whole app, with toast feedback.
// Falls back to a hidden <textarea> + execCommand when the async Clipboard API is
// unavailable (e.g. non-secure context), so copy still works on http://localhost.
import { toast } from './toast';

export async function copyText(text: string, label = 'Copied'): Promise<boolean> {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
    } else {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.top = '-9999px';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      document.body.removeChild(ta);
    }
    if (label) toast.success(label, { ttl: 2200 });
    return true;
  } catch {
    toast.error('Copy failed');
    return false;
  }
}
