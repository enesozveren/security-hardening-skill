function esc(s: unknown) {
  return String(s ?? '').replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
}

export function renderInvoiceHtml(order: { id: string; total_cents: number; gift_note?: string | null; created_at: Date }) {
  return `<!doctype html><html><body>
<h1>Invoice ${esc(order.id)}</h1>
<p>Date: ${esc(order.created_at.toISOString())}</p>
<p>Total: ${(order.total_cents / 100).toFixed(2)} EUR</p>
<p>Note: ${esc(order.gift_note)}</p>
</body></html>`;
}
