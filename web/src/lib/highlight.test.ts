import { describe, expect, it } from 'vitest';
import { MAX_HIGHLIGHT_CHARS, highlightLines, languageFor, tokenize } from './highlight';

const join = (t: { s: string }[]) => t.map((x) => x.s).join('');
const kinds = (text: string, lang: string) => tokenize(text, lang).filter((t) => t.k).map((t) => `${t.k}:${t.s}`);

describe('which language', () => {
  it('goes by extension and well-known names', () => {
    expect(languageFor('src/main.rs')).toBe('rust');
    expect(languageFor('a/b/App.TSX')).toBe('js');
    expect(languageFor('Makefile')).toBe('sh');
    expect(languageFor('Cargo.lock')).toBe('toml');
    expect(languageFor('.gitignore')).toBe('sh');
    expect(languageFor('README')).toBeNull();
    expect(languageFor('archive.tar.zst')).toBeNull();
    expect(languageFor('noext')).toBeNull();
  });
});

describe('tokens', () => {
  it('rust: keywords, types, strings, comments, numbers, macros, attributes and lifetimes', () => {
    const k = kinds("#[derive(Debug)]\nfn main<'a>(x: &'a str) -> Option<u32> { // note\n    println!(\"hi {}\", 0x1F); /* b */ let s = 'c'; }", 'rust');
    expect(k).toContain('at:#[derive(Debug)]');
    expect(k).toContain('kw:fn');
    expect(k).toContain("ty:'a");
    expect(k).toContain('ty:Option');
    expect(k).toContain('ty:u32');
    expect(k).toContain('cm:// note');
    expect(k).toContain('at:println');
    expect(k).toContain('st:"hi {}"');
    expect(k).toContain('nu:0x1F');
    expect(k).toContain('cm:/* b */');
    expect(k).toContain("st:'c'");
  });
  it('block comments and strings can span lines, and an unterminated one runs to the end', () => {
    const t = tokenize('a /* one\ntwo */ b "open', 'rust');
    expect(t.find((x) => x.k === 'cm')!.s).toBe('/* one\ntwo */');
    expect(t.at(-1)).toEqual({ k: 'st', s: '"open' });
  });
  it('python: triple quotes, decorators, constants', () => {
    const k = kinds('@app.route("/")\ndef f():\n    """doc\nstring"""\n    return None # c', 'python');
    expect(k).toContain('at:@app.route');
    expect(k).toContain('kw:def');
    expect(k.some((x) => x.startsWith('st:"""doc'))).toBe(true);
    expect(k).toContain('co:None');
    expect(k).toContain('cm:# c');
  });
  it('json: keys differ from values', () => {
    const k = kinds('{"name": "girust", "n": 3, "ok": true, "x": null}', 'json');
    expect(k).toContain('at:"name"');
    expect(k).toContain('st:"girust"');
    expect(k).toContain('nu:3');
    expect(k).toContain('co:true');
  });
  it('toml and yaml: keys, sections, comments', () => {
    expect(kinds('[package]\nname = "x" # c\nversion = 1', 'toml')).toEqual(['ty:[package]', 'at:name', 'st:"x"', 'cm:# c', 'at:version', 'nu:1']);
    expect(kinds('key: value\n# c\nlist:\n  - a: true', 'yaml')).toEqual(['at:key', 'cm:# c', 'at:list', 'at:a', 'co:true']);
  });
  it('shell: variables and comments, but a # inside a string is text', () => {
    const k = kinds('echo "$HOME is #here" # real\nif [ -z ${X} ]; then', 'sh');
    expect(k).toContain('at:$HOME');
    expect(k).toContain('cm:# real');
    expect(k).toContain('at:${X}');
    expect(k).toContain('kw:if');
    expect(k.filter((x) => x.startsWith('cm:'))).toHaveLength(1);
  });
  it('c: #include is not a comment', () => {
    const k = kinds('#include <stdio.h>\nint main() { return 0; } // end', 'c');
    expect(k).toContain('kw:#include');
    expect(k).toContain('ty:int');
    expect(k).toContain('cm:// end');
  });
  it('markup: tags, attributes, strings, comments; text between tags is plain', () => {
    const k = kinds('<!-- c --><div class="a" id=b>hi <b>there</b></div>', 'html');
    expect(k).toContain('cm:<!-- c -->');
    expect(k).toContain('tg:div');
    expect(k).toContain('at:class');
    expect(k).toContain('st:"a"');
    expect(tokenize('<p>text</p>', 'html').find((t) => t.s === 'text')!.k).toBe('');
  });
});

describe('the one rule: tokens joined are exactly the input', () => {
  const langs = ['rust', 'js', 'python', 'c', 'cpp', 'go', 'java', 'sh', 'sql', 'css', 'toml', 'yaml', 'json', 'html', 'lua', 'ruby', 'php'];
  const samples = [
    '',
    'plain words',
    'fn main() {\n    let x = "unterminated\n}\n',
    "/* never closed\n'a' \"b\" `c` <!-- x\n",
    '<script>alert(1)</script> & &amp; <img src=x onerror=alert(1)>',
    '\t\t  mixed \r\n windows \r\n line endings\r\n',
    '0x 1..2 5.max .5 1e-3 1_000 $ @ # \\ \' " ` ',
    '🦀 unicode 名前 ünï',
    'a'.repeat(5000) + '\n' + '"'.repeat(999),
    '[[[[ {{{{ ((((  ]]]] }}}}',
  ];
  for (const lang of langs) {
    it(`${lang}`, () => {
      for (const s of samples) expect(join(tokenize(s, lang))).toBe(s);
    });
  }
  it('random text, every language', () => {
    let seed = 42;
    const rnd = () => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff;
    const alphabet = ['a', 'Z', '_', '1', '.', ' ', '\n', '"', "'", '`', '/', '*', '#', '<', '>', '!', '-', '[', ']', '{', '}', '$', '@', '\\', '=', ':', '(', ')', '\t'];
    for (let n = 0; n < 150; n++) {
      const s = Array.from({ length: 80 }, () => alphabet[Math.floor(rnd() * alphabet.length)]).join('');
      for (const lang of langs) expect(join(tokenize(s, lang))).toBe(s);
    }
  });
  it('lines: split at newlines, a trailing newline is not an extra line, rejoins to the text', () => {
    const text = 'a /* x\ny */ b\nlast\n';
    const lines = highlightLines(text, 'f.rs');
    expect(lines.map((l) => l.map((t) => t.s).join(''))).toEqual(['a /* x', 'y */ b', 'last']);
    expect(highlightLines('no newline', 'x.rs')).toHaveLength(1);
    expect(highlightLines('', 'x.rs')).toEqual([[]]);
  });
  it('unknown files and huge files stay plain', () => {
    expect(tokenize('fn x() {}', 'nope')).toEqual([{ k: '', s: 'fn x() {}' }]);
    const big = 'let x = 1;\n'.repeat(Math.ceil(MAX_HIGHLIGHT_CHARS / 10) + 10);
    expect(tokenize(big, 'rust')).toHaveLength(1);
    expect(highlightLines('fn x() {}', 'README')[0]).toEqual([{ k: '', s: 'fn x() {}' }]);
  });
});
