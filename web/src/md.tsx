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

  let skipTo = -1;
  lines.forEach((raw, li) => {
    if (li < skipTo) return; // lines consumed by a table above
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
    // Markdown pipe tables: a header row whose next line is a |---|
    // separator opens a table; body rows follow until a non-row line.
    const headerCells = splitTableRow(raw);
    if (headerCells.length >= 2 && li + 1 < lines.length && /^\s*\|?[\s:|-]+\|?\s*$/.test(lines[li + 1]) && lines[li + 1].includes("-")) {
      flush();
      const rows: string[][] = [];
      let j = li + 2;
      while (j < lines.length) {
        const rowCells = splitTableRow(lines[j]);
        if (rowCells.length === 0) break;
        rows.push(rowCells);
        j++;
      }
      blocks.push(
        <table key={`t${li}`}>
          <thead>
            <tr>{headerCells.map((h, i) => <th key={`h${i}`}>{inline(h, `th${li}-${i}`)}</th>)}</tr>
          </thead>
          <tbody>
            {rows.map((r, ri) => (
              <tr key={`r${ri}`}>{r.map((cell, ci) => <td key={`c${ci}`}>{inline(cell, `td${li}-${ri}-${ci}`)}</td>)}</tr>
            ))}
          </tbody>
        </table>,
      );
      skipTo = j; // the table consumed these lines
      return;
    }
    flush();
    if (raw.trim() === "") {
      // A blank line in the model's answer is a paragraph break - render it
      // as real vertical space instead of swallowing it, otherwise long
      // answers (reports, multi-point findings) cram into one block.
      blocks.push(
        <div key={`sp${li}`} style={{ height: 10 }} />,
      );
      return;
    }
    blocks.push(<p key={`p${li}`}>{inline(raw, `p${li}`)}</p>);
  });
  flush();

  return <div className="chat-md">{blocks}</div>;
}

// splitTableRow parses one markdown table row into cells ("| a | b |" and
// "a | b" both work); empty when the line is not a row (including the
// |---| separator, which never renders as cells).
function splitTableRow(line: string): string[] {
  const t = line.trim();
  if (!t.includes("|")) return [];
  const stripped = t.startsWith("|") ? t.slice(1) : t;
  const body = stripped.endsWith("|") ? stripped.slice(0, -1) : stripped;
  const cells = body.split("|").map((c) => c.trim());
  if (cells.length > 0 && cells.every((c) => /^:?-{2,}:?$/.test(c))) return [];
  return cells;
}
