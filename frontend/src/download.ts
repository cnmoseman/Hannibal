// Trigger a browser download via a transient object URL. Shared by every surface
// that offers a "download / export" (command output, findings export, posture,
// parsed targets) instead of each re-implementing the anchor + URL dance.
export function downloadBlob(filename: string, blob: Blob): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  // Defer the revoke: revoking in the same tick as click() can truncate or empty the
  // download in some browsers (Firefox, large blobs). Mirrors console/lib/dom.ts.
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function downloadText(filename: string, text: string, type = 'text/plain;charset=utf-8'): void {
  downloadBlob(filename, new Blob([text], { type }));
}
