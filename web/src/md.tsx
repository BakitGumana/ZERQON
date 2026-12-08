import type { ReactNode } from "react";

// Minimal safe markdown for chat answers (no dependencies, no innerHTML):
// **bold**, *italic*, `code`, "- " bullets, "1. " ordered lists. Everything
// is built as React elements, so model output can never inject HTML.
// Typographic dashes are normalised to plain hyphens at render time - the
// console does not use em-dashes.

const DASHES = /[--]/g;

function inline(text: string, key: string): ReactNode[] {
  const clean = text.replace(DASHES, "-");
  const out: ReactNode[] = [];
  let rest = clean;
  let n = 0;
  const pattern = /(\*\*([^*]+)\*\*)|(\*([^*]+)\*)|(`([^`]+)`)/;
  while (rest.length > 0) {
    const m = rest.match(pattern);
    if (!m || m.index === undefined) {
      out.push(rest);
      break;
    }
    if (m.index > 0) out.push(rest.slice(0, m.index));
    const k = `${key}-${n++}`;
    if (m[2] !== undefined) out.push(<strong key={k}>{m[2]}</strong>);
    else if (m[4] !== undefined) out.push(<em key={k}>{m[4]}</em>);
    else out.push(<code key={k} className="mono">{m[6]}</code>);
    rest = rest.slice(m.index + m[0].length);
  }
  return out;
}

export function Md({ text }: { text: string }) {
  const lines = text.replace(/\r\n/g, "\n").split("\n");
  const blocks: ReactNode[] = [];
  let items: ReactNode[] = [];
  let ordered = false;
  let bi = 0;

  const flush = () => {
    if (items.length === 0) return;
    const k = `b${bi++}`;
    blocks.push(
      ordered
        ? <ol key={k}>{items.map((item, i) => <li key={`${k}-${i}`}>{item}</li>)}</ol>
        : <ul key={k}>{items.map((item, i) => <li key={`${k}-${i}`}>{item}</li>)}</ul>,
    );
    items = [];
  };

  lines.forEach((raw, li) => {
    const bullet = raw.match(/^\s*[-*]\s+(.*)$/);
    const num = raw.match(/^\s*\d+[.)]\s+(.*)$/);
    if (bullet) {
      if (ordered) flush();
      ordered = false;
      items.push(inline(bullet[1], `l${li}`));
      return;
    }
    if (num) {
      if (!ordered && items.length > 0) flush();
      ordered = true;
      items.push(inline(num[1], `l${li}`));
      return;
    }
    flush();
    if (raw.trim() === "") return;
    blocks.push(<p key={`p${li}`}>{inline(raw, `p${li}`)}</p>);
  });
  flush();

  return <div className="chat-md">{blocks}</div>;
}
