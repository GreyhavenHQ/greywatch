import type { ReactNode } from "react";

/**
 * A small Markdown renderer for model output (summaries, finding details).
 * It builds React elements only: no HTML is parsed or injected, so model
 * text (which can quote captured, attacker-controlled content) stays text.
 * Supported: paragraphs, headings, lists, quotes, code fences, pipe tables,
 * `code`, **bold**, *italic* and [links](url) (shown as text: the app opens
 * no URLs).
 */
export function Markdown({ text }: { text?: string | null }) {
  if (!text) return null;
  return <div className="md">{blocks(text.replace(/\r\n?/g, "\n").split("\n"))}</div>;
}

function blocks(lines: string[]): ReactNode[] {
  const out: ReactNode[] = [];
  let i = 0;
  const key = () => out.length;
  while (i < lines.length) {
    const line = lines[i];
    const t = line.trim();
    if (!t) {
      i++;
      continue;
    }
    // ``` fenced code
    if (t.startsWith("```")) {
      const code: string[] = [];
      i++;
      while (i < lines.length && !lines[i].trim().startsWith("```")) code.push(lines[i++]);
      i++;
      out.push(
        <pre key={key()} className="pre">
          {code.join("\n")}
        </pre>,
      );
      continue;
    }
    const h = /^(#{1,6})\s+(.*)$/.exec(t);
    if (h) {
      out.push(
        <p key={key()} className={`md-h md-h${Math.min(h[1].length, 3)}`}>
          {inline(h[2])}
        </p>,
      );
      i++;
      continue;
    }
    if (t.startsWith("|")) {
      const rows: string[][] = [];
      while (i < lines.length && lines[i].trim().startsWith("|")) {
        const cells = lines[i].trim().replace(/^\||\|$/g, "").split("|").map((c) => c.trim());
        if (!cells.every((c) => /^:?-{2,}:?$/.test(c))) rows.push(cells);
        i++;
      }
      const [head, ...body] = rows;
      out.push(
        <div key={key()} className="table-wrap">
          <table>
            <thead>
              <tr>{head.map((c, j) => <th key={j}>{inline(c)}</th>)}</tr>
            </thead>
            <tbody>
              {body.map((r, k) => (
                <tr key={k}>{r.map((c, j) => <td key={j}>{inline(c)}</td>)}</tr>
              ))}
            </tbody>
          </table>
        </div>,
      );
      continue;
    }
    const ul = /^[-*+]\s+/;
    const ol = /^\d+[.)]\s+/;
    if (ul.test(t) || ol.test(t)) {
      const ordered = ol.test(t);
      const re = ordered ? ol : ul;
      const items: string[] = [];
      while (i < lines.length && lines[i].trim()) {
        const l = lines[i].trim();
        if (re.test(l)) items.push(l.replace(re, ""));
        else if (ul.test(l) || ol.test(l)) items.push(l.replace(ul, "").replace(ol, "")); // nested: flattened
        else items[items.length - 1] += ` ${l}`; // continuation line
        i++;
      }
      const lis = items.map((it, j) => <li key={j}>{inline(it)}</li>);
      out.push(ordered ? <ol key={key()}>{lis}</ol> : <ul key={key()}>{lis}</ul>);
      continue;
    }
    if (t.startsWith(">")) {
      const q: string[] = [];
      while (i < lines.length && lines[i].trim().startsWith(">")) q.push(lines[i++].trim().replace(/^>\s?/, ""));
      out.push(<blockquote key={key()}>{blocks(q)}</blockquote>);
      continue;
    }
    const para: string[] = [];
    while (i < lines.length) {
      const l = lines[i].trim();
      if (!l || l.startsWith("```") || l.startsWith("|") || l.startsWith(">") || /^#{1,6}\s/.test(l)) break;
      if (para.length > 0 && (ul.test(l) || ol.test(l))) break;
      para.push(l);
      i++;
    }
    out.push(<p key={key()}>{inline(para.join(" "))}</p>);
  }
  return out;
}

// No _underscore_ emphasis: model output is full of snake_case names.
const INLINE = /(`[^`]+`)|(\*\*[^*]+\*\*)|(\[[^\]]+\]\([^)\s]+\))|(\*[^*\s][^*]*\*)/g;

function inline(s: string): ReactNode[] {
  const out: ReactNode[] = [];
  let last = 0;
  for (const m of s.matchAll(INLINE)) {
    const at = m.index ?? 0;
    if (at > last) out.push(s.slice(last, at));
    const k = out.length;
    const tok = m[0];
    if (m[1]) out.push(<code key={k}>{tok.slice(1, -1)}</code>);
    else if (m[2]) out.push(<strong key={k}>{inline(tok.slice(2, -2))}</strong>);
    else if (m[3]) {
      const l = /^\[([^\]]+)\]\(([^)\s]+)\)$/.exec(tok);
      out.push(
        <span key={k} title={l?.[2]}>
          {l?.[1]} <span className="muted">({l?.[2]})</span>
        </span>,
      );
    } else out.push(<em key={k}>{inline(tok.slice(1, -1))}</em>);
    last = at + tok.length;
  }
  if (last < s.length) out.push(s.slice(last));
  return out;
}
