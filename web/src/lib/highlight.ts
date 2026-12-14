// A small syntax highlighter. No dependency, no HTML: it turns text into tokens and the page
// renders them as Svelte text nodes, so file contents can never become markup. The one rule that
// matters (and is tested for every language): the tokens joined together are EXACTLY the input.
//
// It is a lexer, not a parser: comments, strings, numbers, keywords, types, constants, function
// names and a few language specifics. Good enough to read code by; not an IDE.

export type Kind = '' | 'cm' | 'st' | 'nu' | 'kw' | 'ty' | 'co' | 'fn' | 'at' | 'tg' | 'pu';
export interface Token {
  k: Kind;
  s: string;
}

interface Lang {
  line?: string[]; // line comment starters
  block?: [string, string][]; // block comments
  quotes?: string[]; // string delimiters
  triple?: string[]; // triple-quoted strings (python)
  backtick?: boolean; // JS template literals / shell command substitution: plain string handling
  kw: string;
  co?: string; // constants (true, false, null ...)
  ty?: string; // known type names
  upperType?: boolean; // Capitalised identifiers are types
  rustLike?: boolean; // 'a lifetimes, name! macros, #[attributes]
  dollar?: boolean; // $var (shell, php)
  atWord?: boolean; // @decorator / @rule
  keyed?: boolean; // `key:` / `key =` at the start of a line (yaml, toml, ini)
  json?: boolean;
  markup?: boolean;
}

const w = (s: string) => new Set(s.split(/\s+/).filter(Boolean));

const C_KW = 'if else for while do switch case break continue return goto default sizeof typedef struct union enum static extern const volatile inline register auto';
const C_TY = 'int long short char float double void unsigned signed size_t ssize_t uint8_t uint16_t uint32_t uint64_t int8_t int16_t int32_t int64_t bool FILE';

const LANGS: Record<string, Lang> = {
  rust: {
    line: ['//'], block: [['/*', '*/']], quotes: ['"', "'"], rustLike: true, upperType: true,
    kw: 'as async await break const continue crate dyn else enum extern fn for if impl in let loop match mod move mut pub ref return self Self static struct super trait type unsafe use where while union',
    co: 'true false None Some Ok Err',
    ty: 'i8 i16 i32 i64 i128 isize u8 u16 u32 u64 u128 usize f32 f64 bool char str String Vec Option Result Box Rc Arc',
  },
  js: {
    line: ['//'], block: [['/*', '*/']], quotes: ['"', "'", '`'], upperType: true,
    kw: 'async await break case catch class const continue debugger default delete do else export extends finally for from function if import in instanceof let new of return static super switch this throw try typeof var void while with yield get set as type interface enum implements namespace declare readonly public private protected abstract keyof',
    co: 'true false null undefined NaN Infinity',
  },
  python: {
    line: ['#'], quotes: ['"', "'"], triple: ['"""', "'''"], upperType: true, atWord: true,
    kw: 'and as assert async await break class continue def del elif else except finally for from global if import in is lambda nonlocal not or pass raise return try while with yield match case',
    co: 'True False None self cls',
  },
  c: { line: ['//'], block: [['/*', '*/']], quotes: ['"', "'"], kw: C_KW + ' #include #define #ifdef #ifndef #endif #if #else #pragma', co: 'NULL true false', ty: C_TY },
  cpp: {
    line: ['//'], block: [['/*', '*/']], quotes: ['"', "'"], upperType: true,
    kw: C_KW + ' class namespace template typename public private protected virtual override final new delete this using try catch throw operator constexpr noexcept nullptr explicit friend mutable #include #define #ifdef #ifndef #endif #if #else #pragma',
    co: 'NULL true false nullptr', ty: C_TY + ' string vector map set auto',
  },
  go: {
    line: ['//'], block: [['/*', '*/']], quotes: ['"', "'", '`'], upperType: true,
    kw: 'break case chan const continue default defer else fallthrough for func go goto if import interface map package range return select struct switch type var',
    co: 'true false nil iota', ty: 'int int8 int16 int32 int64 uint uint8 uint16 uint32 uint64 uintptr float32 float64 string bool byte rune error any',
  },
  java: {
    line: ['//'], block: [['/*', '*/']], quotes: ['"', "'"], upperType: true, atWord: true,
    kw: 'abstract assert break case catch class const continue default do else enum extends final finally for goto if implements import instanceof interface native new package private protected public return static strictfp super switch synchronized this throw throws transient try void volatile while var record sealed permits',
    co: 'true false null', ty: 'int long short byte char float double boolean String Object',
  },
  sh: { line: ['#'], quotes: ['"', "'", '`'], dollar: true, kw: 'if then else elif fi for while until do done case esac in function select time export local readonly return exit break continue source alias unset', co: 'true false' },
  sql: { line: ['--'], block: [['/*', '*/']], quotes: ["'", '"'], kw: 'select from where insert into values update set delete create table alter drop index primary key foreign references not null default unique and or in is like join left right inner outer on group by order having limit offset union all as distinct case when then else end begin commit rollback transaction pragma', co: 'true false null' },
  css: { block: [['/*', '*/']], quotes: ['"', "'"], atWord: true, kw: '', co: 'inherit initial unset none auto' },
  toml: { line: ['#'], quotes: ['"', "'"], keyed: true, kw: '', co: 'true false' },
  yaml: { line: ['#'], quotes: ['"', "'"], keyed: true, kw: '', co: 'true false null yes no on off' },
  json: { quotes: ['"'], json: true, kw: '', co: 'true false null' },
  html: { markup: true, kw: '' },
  lua: { line: ['--'], block: [['--[[', ']]']], quotes: ['"', "'"], kw: 'and break do else elseif end for function goto if in local not or repeat return then until while', co: 'true false nil' },
  ruby: { line: ['#'], quotes: ['"', "'"], upperType: true, kw: 'alias and begin break case class def defined do else elsif end ensure for if in module next not or redo rescue retry return self super then undef unless until when while yield require include', co: 'true false nil' },
  php: { line: ['//', '#'], block: [['/*', '*/']], quotes: ['"', "'"], dollar: true, upperType: true, kw: 'abstract and as break case catch class clone const continue declare default do echo else elseif empty enddeclare endfor endforeach endif endswitch endwhile extends final finally fn for foreach function global if implements include interface isset list namespace new or print private protected public require return static switch throw trait try unset use var while yield', co: 'true false null TRUE FALSE NULL' },
};

const EXT: Record<string, string> = {
  rs: 'rust', js: 'js', mjs: 'js', cjs: 'js', jsx: 'js', ts: 'js', tsx: 'js', mts: 'js', cts: 'js', svelte: 'html', vue: 'html',
  py: 'python', pyw: 'python', c: 'c', h: 'c', cc: 'cpp', cpp: 'cpp', cxx: 'cpp', hpp: 'cpp', hh: 'cpp', go: 'go', java: 'java', kt: 'java', kts: 'java',
  sh: 'sh', bash: 'sh', zsh: 'sh', fish: 'sh', sql: 'sql', css: 'css', scss: 'css', less: 'css', toml: 'toml', yaml: 'yaml', yml: 'yaml',
  json: 'json', jsonc: 'json', webmanifest: 'json', html: 'html', htm: 'html', xml: 'html', svg: 'html', xhtml: 'html', lua: 'lua', rb: 'ruby', php: 'php',
  ini: 'toml', cfg: 'toml', conf: 'toml', lock: 'toml', service: 'toml',
};
const NAMES: Record<string, string> = { Makefile: 'sh', Dockerfile: 'sh', Containerfile: 'sh', '.gitignore': 'sh', '.bashrc': 'sh', '.zshrc': 'sh', 'Cargo.lock': 'toml', '.env': 'sh' };

/** The highlighter for a file name, or null when there is none (plain text). */
export function languageFor(filename: string): string | null {
  const base = filename.split('/').pop() ?? '';
  if (NAMES[base]) return NAMES[base]!;
  const dot = base.lastIndexOf('.');
  if (dot <= 0 && !NAMES[base]) return dot === 0 ? (EXT[base.slice(1)] ?? null) : null;
  return EXT[base.slice(dot + 1).toLowerCase()] ?? null;
}

/** Above this size highlighting is skipped: the page would be slow for little gain. */
export const MAX_HIGHLIGHT_CHARS = 300_000;

const isIdStart = (c: string) => /[A-Za-z_$]/.test(c);
const isIdPart = (c: string) => /[A-Za-z0-9_$]/.test(c);
const isDigit = (c: string) => c >= '0' && c <= '9';

const cache = new Map<string, { kw: Set<string>; co: Set<string>; ty: Set<string> }>();
function sets(name: string, lang: Lang) {
  let s = cache.get(name);
  if (!s) {
    s = { kw: w(lang.kw), co: w(lang.co ?? ''), ty: w(lang.ty ?? '') };
    cache.set(name, s);
  }
  return s;
}

function push(out: Token[], k: Kind, s: string) {
  if (!s) return;
  const last = out[out.length - 1];
  if (last && last.k === k) last.s += s;
  else out.push({ k, s });
}

/** Tokens for the whole text; `lang` is a key of the language table. */
export function tokenize(text: string, lang: string): Token[] {
  const spec = LANGS[lang];
  if (!spec || text.length > MAX_HIGHLIGHT_CHARS) return [{ k: '', s: text }];
  if (spec.markup) return tokenizeMarkup(text);
  const { kw, co, ty } = sets(lang, spec);
  const out: Token[] = [];
  const n = text.length;
  let i = 0;
  let lineStart = true; // only whitespace so far on this line

  while (i < n) {
    const c = text[i]!;

    if (c === '\n') {
      push(out, '', c);
      i++;
      lineStart = true;
      continue;
    }
    if (c === ' ' || c === '\t' || c === '\r') {
      push(out, '', c);
      i++;
      continue;
    }
    // a yaml list marker (`- key: v`) does not stop the key that follows from being a key
    if (spec.keyed && lang === 'yaml' && lineStart && c === '-' && (text[i + 1] === ' ' || text[i + 1] === '\n')) {
      push(out, '', c);
      i++;
      continue;
    }

    // comments
    let matched = false;
    for (const [a, b] of spec.block ?? []) {
      if (text.startsWith(a, i)) {
        const end = text.indexOf(b, i + a.length);
        const stop = end === -1 ? n : end + b.length;
        push(out, 'cm', text.slice(i, stop));
        i = stop;
        matched = true;
        break;
      }
    }
    if (matched) {
      lineStart = false;
      continue;
    }
    for (const a of spec.line ?? []) {
      // `#include` is not a comment in C-like languages
      if (text.startsWith(a, i) && !(a === '#' && /^#(include|define|ifdef|ifndef|endif|if|else|pragma)\b/.test(text.slice(i, i + 9)) && (lang === 'c' || lang === 'cpp'))) {
        let e = text.indexOf('\n', i);
        if (e === -1) e = n;
        push(out, 'cm', text.slice(i, e));
        i = e;
        matched = true;
        break;
      }
    }
    if (matched) {
      lineStart = false;
      continue;
    }

    // strings
    for (const t of spec.triple ?? []) {
      if (text.startsWith(t, i)) {
        const end = text.indexOf(t, i + 3);
        const stop = end === -1 ? n : end + 3;
        push(out, 'st', text.slice(i, stop));
        i = stop;
        matched = true;
        break;
      }
    }
    if (matched) {
      lineStart = false;
      continue;
    }
    if (spec.quotes?.includes(c) && !(spec.rustLike && c === "'" && isLifetime(text, i))) {
      let j = i + 1;
      const multiline = c === '`' || (lang === 'rust' && c === '"') || (lang === 'go' && c === '`');
      while (j < n) {
        const d = text[j]!;
        if (d === '\\' && lang !== 'sh') j += 2;
        else if (d === c) {
          j++;
          break;
        } else if (d === '\n' && !multiline) break;
        else j++;
      }
      const s = text.slice(i, Math.min(j, n));
      // JSON: a string followed by `:` is a key
      let kind: Kind = 'st';
      if (spec.json) {
        let k = Math.min(j, n);
        while (text[k] === ' ' || text[k] === '\t') k++;
        if (text[k] === ':') kind = 'at';
      } else if (spec.keyed && lineStart) {
        let k = Math.min(j, n);
        while (text[k] === ' ') k++;
        if (text[k] === ':' || text[k] === '=') kind = 'at';
      }
      if (spec.dollar && c === '"' && kind === 'st') {
        // $VAR and ${VAR} inside double quotes are variables, the rest stays string
        let last = 0;
        for (const m of s.matchAll(/\$\{[^}]*\}|\$[A-Za-z_][A-Za-z0-9_]*/g)) {
          push(out, 'st', s.slice(last, m.index));
          push(out, 'at', m[0]);
          last = m.index + m[0].length;
        }
        push(out, 'st', s.slice(last));
      } else push(out, kind, s);
      i = Math.min(j, n);
      lineStart = false;
      continue;
    }

    // numbers
    if (isDigit(c) || (c === '.' && isDigit(text[i + 1] ?? '') && !isIdPart(text[i - 1] ?? ' '))) {
      let j = i + 1;
      while (j < n && /[0-9A-Za-z_.]/.test(text[j]!)) {
        // stop before a method call / range like `1..2` or `5.max`
        if (text[j] === '.' && !isDigit(text[j + 1] ?? '')) break;
        j++;
      }
      push(out, 'nu', text.slice(i, j));
      i = j;
      lineStart = false;
      continue;
    }

    // rust attributes and lifetimes, decorators, @rules, $vars
    if (spec.rustLike && c === '#' && (text[i + 1] === '[' || (text[i + 1] === '!' && text[i + 2] === '['))) {
      let depth = 0;
      let j = i;
      for (; j < n; j++) {
        if (text[j] === '[') depth++;
        else if (text[j] === ']' && --depth === 0) {
          j++;
          break;
        } else if (text[j] === '\n') break;
      }
      push(out, 'at', text.slice(i, j));
      i = j;
      continue;
    }
    if (spec.rustLike && c === "'" && isLifetime(text, i)) {
      let j = i + 1;
      while (j < n && isIdPart(text[j]!)) j++;
      push(out, 'ty', text.slice(i, j));
      i = j;
      continue;
    }
    if (spec.atWord && c === '@' && isIdStart(text[i + 1] ?? '')) {
      let j = i + 1;
      while (j < n && /[A-Za-z0-9_.-]/.test(text[j]!)) j++;
      push(out, lang === 'css' ? 'kw' : 'at', text.slice(i, j));
      i = j;
      lineStart = false;
      continue;
    }
    if (spec.dollar && c === '$') {
      let j = i + 1;
      if (text[j] === '{') {
        const e = text.indexOf('}', j);
        j = e === -1 ? n : e + 1;
      } else if (text[j] === '(') {
        // $(command): colour only the dollar
        push(out, 'at', '$');
        i++;
        continue;
      } else while (j < n && /[A-Za-z0-9_@*#?$!-]/.test(text[j]!)) j++;
      push(out, 'at', text.slice(i, Math.max(j, i + 1)));
      i = Math.max(j, i + 1);
      lineStart = false;
      continue;
    }
    if (lang === 'css' && (c === '#' || c === '-') ) {
      const m = c === '#' ? /^#[0-9a-fA-F]{3,8}\b/.exec(text.slice(i, i + 10)) : /^--[A-Za-z0-9_-]+/.exec(text.slice(i, i + 60));
      if (m) {
        push(out, c === '#' ? 'nu' : 'at', m[0]);
        i += m[0].length;
        continue;
      }
    }

    // identifiers
    if (isIdStart(c) || (lang === 'c' || lang === 'cpp') && c === '#') {
      let j = i + 1;
      while (j < n && (isIdPart(text[j]!) || (spec.keyed && (text[j] === '-' || text[j] === '.')))) j++;
      const word = text.slice(i, j);
      let kind: Kind = '';
      if (kw.has(word)) kind = 'kw';
      else if (co.has(word)) kind = 'co';
      else if (ty.has(word)) kind = 'ty';
      else {
        let k = j;
        while (text[k] === ' ' || text[k] === '\t') k++;
        if (spec.keyed && lineStart && (text[k] === ':' || text[k] === '=')) kind = 'at';
        else if (spec.rustLike && text[j] === '!' && text[j + 1] !== '=') kind = 'at'; // macro
        else if (text[j] === '(' && !spec.json) kind = 'fn';
        else if (spec.upperType && word[0]! >= 'A' && word[0]! <= 'Z' && /[a-z]/.test(word) ) kind = 'ty';
        else if (spec.upperType && word.length > 1 && word === word.toUpperCase() && /[A-Z]/.test(word) && /_/.test(word)) kind = 'co';
      }
      push(out, kind, word);
      i = j;
      lineStart = false;
      continue;
    }

    // toml/ini [section]
    if (spec.keyed && lineStart && c === '[') {
      let e = text.indexOf('\n', i);
      if (e === -1) e = n;
      push(out, 'ty', text.slice(i, e));
      i = e;
      continue;
    }

    push(out, '', c);
    i++;
    lineStart = false;
  }
  return out;
}

function isLifetime(text: string, i: number): boolean {
  // 'a or 'static, not 'a' (a char literal)
  if (!isIdStart(text[i + 1] ?? '')) return false;
  let j = i + 1;
  while (j < text.length && isIdPart(text[j]!)) j++;
  return text[j] !== "'";
}

function tokenizeMarkup(text: string): Token[] {
  const out: Token[] = [];
  const n = text.length;
  let i = 0;
  while (i < n) {
    if (text.startsWith('<!--', i)) {
      const e = text.indexOf('-->', i + 4);
      const stop = e === -1 ? n : e + 3;
      push(out, 'cm', text.slice(i, stop));
      i = stop;
    } else if (text[i] === '<' && /[A-Za-z/!?]/.test(text[i + 1] ?? '')) {
      // a tag: name, attributes, strings
      let j = i + 1;
      if (text[j] === '/' || text[j] === '!' || text[j] === '?') j++;
      const nameStart = j;
      while (j < n && /[A-Za-z0-9:_.-]/.test(text[j]!)) j++;
      push(out, 'pu', text.slice(i, nameStart));
      push(out, 'tg', text.slice(nameStart, j));
      while (j < n && text[j] !== '>') {
        const c = text[j]!;
        if (c === '"' || c === "'") {
          let e = j + 1;
          while (e < n && text[e] !== c) e++;
          push(out, 'st', text.slice(j, Math.min(e + 1, n)));
          j = Math.min(e + 1, n);
        } else if (/[A-Za-z_:@.-]/.test(c)) {
          let e = j + 1;
          while (e < n && /[A-Za-z0-9_:@.-]/.test(text[e]!)) e++;
          push(out, 'at', text.slice(j, e));
          j = e;
        } else {
          push(out, c === '\n' || c === ' ' || c === '\t' ? '' : 'pu', c);
          j++;
        }
      }
      if (j < n) {
        push(out, 'pu', '>');
        j++;
      }
      i = j;
    } else {
      let e = text.indexOf('<', i + 1);
      if (e === -1) e = n;
      push(out, '', text.slice(i, e));
      i = e;
    }
  }
  return out;
}

/** The tokens split into lines (a comment or string that spans lines is cut at each newline). */
export function highlightLines(text: string, filename: string): Token[][] {
  const lang = languageFor(filename);
  const tokens = lang ? tokenize(text, lang) : [{ k: '' as Kind, s: text }];
  const lines: Token[][] = [[]];
  for (const t of tokens) {
    const parts = t.s.split('\n');
    parts.forEach((p, idx) => {
      if (idx > 0) lines.push([]);
      if (p) lines[lines.length - 1]!.push({ k: t.k, s: p });
    });
  }
  // a trailing newline does not make an extra visible line
  if (lines.length > 1 && lines[lines.length - 1]!.length === 0) lines.pop();
  return lines;
}
