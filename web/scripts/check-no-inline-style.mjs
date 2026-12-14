// The app's Content-Security-Policy forbids inline styles (`style-src 'self'`, no 'unsafe-inline'),
// so a static `style="..."` attribute in a template is silently ignored by the browser. This check
// fails the build when one is written; use a class from src/app.css or Svelte's `style:` directive
// (which sets styles through the CSSOM and is allowed).
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..', 'src');
const bad = [];
function walk(dir) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walk(p);
    else if (p.endsWith('.svelte') || p.endsWith('.html')) {
      fs.readFileSync(p, 'utf8').split('\n').forEach((line, i) => {
        if (/\sstyle=["'][^"'{}]*["']/.test(line)) bad.push(`${path.relative(process.cwd(), p)}:${i + 1}: ${line.trim().slice(0, 100)}`);
      });
    }
  }
}
walk(root);
if (bad.length) {
  console.error('Static inline styles are blocked by the CSP. Use a CSS class or a style: directive instead:\n' + bad.join('\n'));
  process.exit(1);
}
console.log('no static inline styles');
