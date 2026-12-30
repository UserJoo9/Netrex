import { h } from "./dom.js";

// Release notes are Markdown. They are rendered as DOM nodes (never innerHTML) block by
// block: headings, bullet and numbered lists, fenced code, rules, quotes and paragraphs.
// Text blocks resolve their own direction (dir="auto" + unicode-bidi: plaintext), and a
// code block is always LTR, monospace and isolated, so an English command inside the
// Arabic UI reads as one piece instead of being reordered.
const SAFE_LINK = /^https?:\/\//i;
const inlineMd = (txt) => String(txt).split(/(\*\*[^*]+\*\*|__[^_]+__|`[^`]+`|\*[^*\s][^*]*\*|\[[^\]]+\]\([^)\s]+\))/)
  .filter((p) => p !== "")
  .map((p) => {
    if (p.startsWith("**") && p.endsWith("**") && p.length > 4) return h("strong", {}, p.slice(2, -2));
    if (p.startsWith("__") && p.endsWith("__") && p.length > 4) return h("strong", {}, p.slice(2, -2));
    if (p.startsWith("`") && p.endsWith("`") && p.length > 2) return h("code", {}, p.slice(1, -1));
    const link = p.match(/^\[([^\]]+)\]\(([^)\s]+)\)$/);
    if (link) return SAFE_LINK.test(link[2])
      ? h("a", { href: link[2], target: "_blank", rel: "noopener noreferrer" }, ...inlineMd(link[1]))
      : link[1];
    if (p.startsWith("*") && p.endsWith("*") && p.length > 2) return h("em", {}, p.slice(1, -1));
    return p;
  });

//: the few languages whose fence tag means nothing to a reader - never printed as a line
const FENCE = /^\s*(?:```|~~~)\s*([A-Za-z0-9_+-]*)\s*$/;
const RULE = /^\s*(?:-{3,}|\*{3,}|_{3,})\s*$/;
const HEAD = /^\s*(#{1,6})\s+(.*)$/;
const UL = /^\s*[-*+]\s+(.*)$/;
const OL = /^\s*(\d{1,3})[.)]\s+(.*)$/;
const QUOTE = /^\s*>\s?(.*)$/;

export function mdLite(body) {
  const lines = String(body || "").replace(/\r\n?/g, "\n").split("\n");
  const out = [];
  // One block at a time, with soft wrapping: a paragraph or a list item runs
  // until a blank line or the next block starts, because the notes are hard
  // wrapped in the source file and each wrapped line is not its own paragraph.
  let buf = null;          // { kind, text: string[], n?: string }
  const flush = () => {
    if (!buf || !buf.text.length) { buf = null; return; }
    const txt = buf.text.join(" ").replace(/\s+/g, " ").trim();
    if (!txt) { buf = null; return; }
    if (buf.kind === "h") out.push(h("div", { class: "cl-h" + (buf.level <= 2 ? " cl-h1" : ""), dir: "auto" }, ...inlineMd(txt)));
    else if (buf.kind === "li") out.push(h("div", { class: "cl-li", dir: "auto" }, ...inlineMd(txt)));
    else if (buf.kind === "ol") out.push(h("div", { class: "cl-li cl-oli", dir: "auto", "data-n": buf.n }, ...inlineMd(txt)));
    else if (buf.kind === "q") out.push(h("div", { class: "cl-q", dir: "auto" }, ...inlineMd(txt)));
    else out.push(h("div", { class: "cl-p", dir: "auto" }, ...inlineMd(txt)));
    buf = null;
  };
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    const fence = line.match(FENCE);
    if (fence) {
      flush();
      const code = [];
      i += 1;
      while (i < lines.length && !FENCE.test(lines[i])) { code.push(lines[i]); i += 1; }
      i += 1;   // the closing fence (or the end of the text)
      while (code.length && !code[0].trim()) code.shift();
      while (code.length && !code[code.length - 1].trim()) code.pop();
      if (code.length) out.push(h("pre", { class: "cl-pre", dir: "ltr", lang: fence[1] || null }, code.join("\n")));
      continue;
    }
    if (!line.trim()) { flush(); i += 1; continue; }
    if (RULE.test(line)) { flush(); out.push(h("div", { class: "cl-rule" })); i += 1; continue; }
    const head = line.match(HEAD);
    if (head) { flush(); buf = { kind: "h", level: head[1].length, text: [head[2]] }; flush(); i += 1; continue; }
    const quote = line.match(QUOTE);
    if (quote) { if (!buf || buf.kind !== "q") { flush(); buf = { kind: "q", text: [] }; } buf.text.push(quote[1]); i += 1; continue; }
    const ul = line.match(UL);
    if (ul) { flush(); buf = { kind: "li", text: [ul[1]] }; i += 1; continue; }
    const ol = line.match(OL);
    if (ol) { flush(); buf = { kind: "ol", n: ol[1], text: [ol[2]] }; i += 1; continue; }
    if (!buf) buf = { kind: "p", text: [] };
    buf.text.push(line.trim());          // a wrapped continuation of the block above
    i += 1;
  }
  flush();
  return out;
}
