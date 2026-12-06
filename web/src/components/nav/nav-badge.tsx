// Nav badges: one pill for counts, one live dot for a running task. Both are
// 18px tall so the rail never shifts when a number appears.

export function NavCount({
  value,
  label,
  tone = "neutral",
}: {
  value: number;
  label: string;
  tone?: "neutral" | "warn";
}) {
  if (!Number.isFinite(value) || value <= 0) return null;
  const text = value > 99 ? "99+" : String(value);
  return (
    <span className={`nav-badge ${tone}`} aria-label={`${label}: ${value}`} title={`${label}: ${value}`}>
      {text}
    </span>
  );
}

export function NavLiveDot({ label = "running" }: { label?: string }) {
  return <span className="nav-live-dot" role="img" aria-label={label} title={label} />;
}
