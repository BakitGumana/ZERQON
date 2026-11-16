// Skeleton: shimmering placeholder bars for loading states.
export function Skeleton(props: { lines?: number }) {
  const n = props.lines ?? 3;
  return (
    <div className="skeleton">
      {Array.from({ length: n }).map((_, i) => (
        <div key={i} className="skel-bar" style={{ width: `${100 - i * 14}%` }} />
      ))}
    </div>
  );
}
