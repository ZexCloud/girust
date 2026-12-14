import { describe, expect, it } from 'vitest';
import { MAX_ROWS_PER_FILE, parseDiff } from './diff';

const PATCH = [
  'diff --git a/src/main.rs b/src/main.rs',
  'index 9027818..95ae4b5 100644',
  '--- a/src/main.rs',
  '+++ b/src/main.rs',
  '@@ -1,3 +1,4 @@ fn main',
  ' fn main(){}',
  '-old line',
  '+new line',
  '+another',
  ' tail',
  'diff --git a/new.txt b/new.txt',
  'new file mode 100644',
  'index 0000000..e69de29',
  '--- /dev/null',
  '+++ b/new.txt',
  '@@ -0,0 +1,2 @@',
  '+a',
  '+b',
  '\\ No newline at end of file',
  '',
].join('\n');

describe('parseDiff', () => {
  const files = parseDiff(PATCH);
  it('splits files and tells what happened to each', () => {
    expect(files.map((f) => [f.path, f.status, f.additions, f.deletions])).toEqual([
      ['src/main.rs', 'modified', 2, 1],
      ['new.txt', 'added', 2, 0],
    ]);
  });
  it('numbers old and new lines separately', () => {
    const rows = files[0]!.rows;
    expect(rows[0]).toMatchObject({ kind: 'hunk' });
    expect(rows[1]).toMatchObject({ kind: 'ctx', oldNo: 1, newNo: 1, text: 'fn main(){}' });
    expect(rows[2]).toMatchObject({ kind: 'del', oldNo: 2, text: 'old line' });
    expect(rows[3]).toMatchObject({ kind: 'add', newNo: 2, text: 'new line' });
    expect(rows[4]).toMatchObject({ kind: 'add', newNo: 3 });
    expect(rows[5]).toMatchObject({ kind: 'ctx', oldNo: 3, newNo: 4, text: 'tail' });
  });
  it('keeps the no-newline marker as a note and does not count it', () => {
    const rows = files[1]!.rows;
    expect(rows.at(-1)).toMatchObject({ kind: 'note', text: 'No newline at end of file' });
    expect(files[1]!.additions).toBe(2);
  });
  it('handles renames, binaries and an empty patch', () => {
    const r = parseDiff('diff --git a/a.txt b/b.txt\nsimilarity index 100%\nrename from a.txt\nrename to b.txt\n');
    expect(r[0]).toMatchObject({ path: 'b.txt', oldPath: 'a.txt', status: 'renamed' });
    const b = parseDiff('diff --git a/x.bin b/x.bin\nBinary files a/x.bin and b/x.bin differ\n');
    expect(b[0]!.status).toBe('binary');
    expect(parseDiff('')).toEqual([]);
  });
  it('shows text as text and cuts a huge file off instead of freezing the page', () => {
    const evil = parseDiff('diff --git a/x b/x\n@@ -0,0 +1 @@\n+<script>alert(1)</script>\n');
    expect(evil[0]!.rows[1]!.text).toBe('<script>alert(1)</script>');
    const many = ['diff --git a/big b/big', `@@ -0,0 +1,${MAX_ROWS_PER_FILE + 50} @@`];
    for (let i = 0; i < MAX_ROWS_PER_FILE + 50; i++) many.push(`+line ${i}`);
    const big = parseDiff(many.join('\n'))[0]!;
    expect(big.rows.length).toBe(MAX_ROWS_PER_FILE);
    expect(big.truncated).toBe(true);
    expect(big.additions).toBe(MAX_ROWS_PER_FILE + 50);
  });
});
