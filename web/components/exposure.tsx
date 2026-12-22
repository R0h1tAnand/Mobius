// One cell per exported component or Binder handler, filled when nothing guards it.
// The words beside the cells carry the same facts for anyone who cannot see them.
const MOST = 40;

export function Exposure({ label, open, total }: { label: string; open: number; total: number }) {
  const shown = Math.min(total, MOST);
  const filled = total > MOST ? Math.round((open / total) * MOST) : open;
  return (
    <div className="exposure">
      <span className="exposure-label">
        <strong className={open ? "text-warn" : ""}>{open}</strong> of {total} {label}
      </span>
      <span className="cells" aria-hidden="true">
        {Array.from({ length: shown }, (_, i) => (
          <i key={i} data-open={i < filled} style={{ animationDelay: `${i * 18}ms` }} />
        ))}
      </span>
    </div>
  );
}
