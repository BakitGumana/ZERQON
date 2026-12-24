// check:i18n (G5): every t("...") key used under src/ must exist in the en
// table of src/i18n.ts. Deliberately dumb: two regexes, no imports.
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";

const root = process.cwd(); // npm run check:i18n executes from web/

function walk(dir, out = []) {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) walk(p, out);
    else if (/\.(tsx?|mjs)$/.test(name)) out.push(p);
  }
  return out;
}

const i18nSrc = readFileSync(join(root, "src", "i18n.ts"), "utf8");
const enBlock = i18nSrc.slice(i18nSrc.indexOf("const en = {"), i18nSrc.indexOf("} as const;"));
const defined = new Set([...enBlock.matchAll(/"([A-Za-z0-9.-]+)":/g)].map((m) => m[1]));

const used = new Map();
for (const file of walk(join(root, "src"))) {
  if (file.endsWith("i18n.ts")) continue; // the table itself, not a consumer
  const src = readFileSync(file, "utf8");
  for (const m of src.matchAll(/\bt\("([^"]+)"\)/g)) {
    if (!used.has(m[1])) used.set(m[1], file);
  }
}

const missing = [...used.keys()].filter((k) => !defined.has(k));
if (missing.length > 0) {
  for (const k of missing) console.error(`missing key "${k}" (used in ${used.get(k)})`);
  process.exit(1);
}
console.log(`check:i18n ok - ${used.size} keys used, ${defined.size} defined`);
