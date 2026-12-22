// The class is what a researcher scans for; the package is context.
export function ClassName({ name }: { name: string }) {
  const cut = name.lastIndexOf(".");
  return (
    <p className="mono">
      <span className="block text-[0.9375rem] font-medium">{name.slice(cut + 1)}</span>
      {cut > 0 && <span className="text-muted">{name.slice(0, cut)}</span>}
    </p>
  );
}
