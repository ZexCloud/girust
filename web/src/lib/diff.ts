// Turns a unified diff (what the API returns) into rows for the diff view, with old and new line
// numbers. Pure and tested; unknown lines are kept as context rather than dropped.

export type RowKind = 'hunk' | 'add' | 'del' | 'ctx' | 'note';

export interface DiffRow {
  kind: RowKind;
  oldNo?: number;
  newNo?: number;
  text: string;
}

export interface FileDiff {
  path: string;
  oldPath?: string;
  status: 'modified' | 'added' | 'deleted' | 'renamed' | 'binary';
  additions: number;
  deletions: number;
  rows: DiffRow[];
  truncated: boolean;
}

/** More rows than this in one file are cut off (the page would be unusable). */
export const MAX_ROWS_PER_FILE = 2500;

export function parseDiff(patch: string): FileDiff[] {
  const files: FileDiff[] = [];
  let f: FileDiff | null = null;
  let oldNo = 0;
  let newNo = 0;
  let inHunk = false;

  for (const raw of patch.split('\n')) {
    const header = /^diff --git a\/(.*?) b\/(.*)$/.exec(raw);
    if (header) {
      f = { path: header[2]!, oldPath: header[1] !== header[2] ? header[1] : undefined, status: 'modified', additions: 0, deletions: 0, rows: [], truncated: false };
      files.push(f);
      inHunk = false;
      continue;
    }
    if (!f) continue;

    if (!inHunk) {
      if (raw.startsWith('new file mode')) f.status = 'added';
      else if (raw.startsWith('deleted file mode')) f.status = 'deleted';
      else if (raw.startsWith('rename from') || raw.startsWith('rename to')) f.status = 'renamed';
      else if (raw.startsWith('Binary files') || raw.startsWith('GIT binary patch')) {
        f.status = 'binary';
        f.rows.push({ kind: 'note', text: 'Binary file not shown' });
      }
    }

    const hunk = /^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@(.*)$/.exec(raw);
    if (hunk) {
      oldNo = Number(hunk[1]);
      newNo = Number(hunk[2]);
      inHunk = true;
      if (f.rows.length < MAX_ROWS_PER_FILE) f.rows.push({ kind: 'hunk', text: raw });
      continue;
    }
    if (!inHunk) continue;

    if (f.rows.length >= MAX_ROWS_PER_FILE) {
      f.truncated = true;
      if (raw.startsWith('+')) f.additions++;
      else if (raw.startsWith('-')) f.deletions++;
      continue;
    }
    if (raw.startsWith('+')) {
      f.additions++;
      f.rows.push({ kind: 'add', newNo: newNo++, text: raw.slice(1) });
    } else if (raw.startsWith('-')) {
      f.deletions++;
      f.rows.push({ kind: 'del', oldNo: oldNo++, text: raw.slice(1) });
    } else if (raw.startsWith('\\')) {
      f.rows.push({ kind: 'note', text: raw.slice(2) });
    } else if (raw === '' && f.rows.length > 0 && files.length > 0) {
      // the final newline of the patch, or an empty context line some tools emit
      continue;
    } else {
      f.rows.push({ kind: 'ctx', oldNo: oldNo++, newNo: newNo++, text: raw.startsWith(' ') ? raw.slice(1) : raw });
    }
  }
  return files;
}
