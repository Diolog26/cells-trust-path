/**
 * The log build gate (decision 2026-11-30-cells-log-filter), beside the environment gate. The node's log shipper passes
 * only the events the image's log schema declares, so a release whose code emits an event or a field the schema does
 * not declare would lose it silently on every node. This gate fails that release instead:
 *
 *   - every `emitCellEvent(...)` call in this repository's image code names a declared event as a string literal, with
 *     an object literal whose every property is one of that event's fields (a spread or a computed key fails);
 *   - the API's CellEvents type (apps/api/src/modules/logging/cell-event.ts) names exactly the schema's API events,
 *     each with exactly its fields, so the type and the schema cannot drift apart;
 *   - every boot.failed record the image's boot steps can write (decision 2026-11-30-cells-boot-failure-visibility)
 *     names its unit, stage and code as literals the schema's closed lists declare: a step's `boot_step('<unit>', …)`,
 *     each `refuse('<stage>', '<code>', …)` and `boot_failed('<unit>', '<stage>', '<code>', …)` call, and each
 *     `log_filter.py boot-failed <unit> <stage> <code>` command line; and every unit, stage and code the schema declares
 *     is one some step uses, so the lists stay closed and no shorter than the code.
 *
 *   node --import tsx src/log-gate.ts [--repo <checkout>]   # exit 1 on any failure
 *
 * registry/release.sh runs it with the environment gate, before any image is built.
 */
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import ts from 'typescript';
import { DEFAULT_REPO, IMAGES } from './env-gate.ts';

export const LOG_SCHEMA = 'apps/infra/cells/image/description/root/usr/share/diolog/log-schema.json';
export const CELL_EVENT_TYPE = 'apps/api/src/modules/logging/cell-event.ts';
/** The image's files, whose boot steps write boot.failed; the filter that defines the calls is not one of them. */
export const IMAGE_ROOT = 'apps/infra/cells/image/description/root';
export const LOG_FILTER = `${IMAGE_ROOT}/usr/lib/diolog/log_filter.py`;
const CODE = /\.(c|m)?[jt]sx?$/;
const TEST = /(\.|\/)(spec|test)\.[cm]?[jt]sx?$|\/__tests__\/|\/test\//;

export interface EventSpec {
  fields: Record<string, string>;
  /** Closed lists: a field's allowed values, or, for a field `valuesOf` ties to another, its lists by that field's value. */
  values?: Record<string, string[] | Record<string, string[]>>;
  valuesOf?: Record<string, string>;
}
export interface LogSchema { events: Record<string, EventSpec> }

/** Every problem with one file's emitCellEvent calls. */
export function checkText(text: string, file: string, schema: LogSchema): string[] {
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, file.endsWith('x') ? ts.ScriptKind.TSX : ts.ScriptKind.TS);
  const problems: string[] = [];
  const at = (n: ts.Node) => `${file}:${sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1}`;
  const visit = (n: ts.Node) => {
    if (ts.isCallExpression(n)) {
      const callee = ts.isIdentifier(n.expression) ? n.expression.text : ts.isPropertyAccessExpression(n.expression) ? n.expression.name.text : '';
      if (callee === 'emitCellEvent') {
        const [event, fields] = n.arguments;
        if (!event || !ts.isStringLiteralLike(event)) problems.push(`${at(n)}: the event is not a string literal`);
        else if (!Object.hasOwn(schema.events, event.text)) problems.push(`${at(n)}: ${event.text} is not an event the log schema declares`);
        else if (!fields || !ts.isObjectLiteralExpression(fields)) problems.push(`${at(n)}: ${event.text}'s fields are not an object literal`);
        else {
          const declared = schema.events[event.text]!.fields;
          for (const p of fields.properties) {
            const name = (ts.isPropertyAssignment(p) || ts.isShorthandPropertyAssignment(p)) && (ts.isIdentifier(p.name) || ts.isStringLiteral(p.name)) ? p.name.text : undefined;
            if (name === undefined) problems.push(`${at(p)}: ${event.text} carries a field the gate cannot name (a spread or a computed key)`);
            else if (!Object.hasOwn(declared, name)) problems.push(`${at(p)}: ${event.text} does not declare ${name}`);
          }
        }
      }
    }
    ts.forEachChild(n, visit);
  };
  visit(sf);
  return problems;
}

/** The CellEvents interface's events and fields, against the schema's api.* events. */
export function checkType(text: string, schema: LogSchema): string[] {
  const sf = ts.createSourceFile(CELL_EVENT_TYPE, text, ts.ScriptTarget.Latest, true);
  const iface = sf.statements.find((s): s is ts.InterfaceDeclaration => ts.isInterfaceDeclaration(s) && s.name.text === 'CellEvents');
  if (!iface) return [`${CELL_EVENT_TYPE}: no CellEvents interface`];
  const typed: Record<string, string[]> = {};
  for (const m of iface.members) {
    if (!ts.isPropertySignature(m) || !m.type || !ts.isTypeLiteralNode(m.type) || !(ts.isStringLiteral(m.name) || ts.isIdentifier(m.name))) return [`${CELL_EVENT_TYPE}: CellEvents has a member the gate cannot read`];
    typed[m.name.text] = m.type.members.map((f) => (f.name && (ts.isIdentifier(f.name) || ts.isStringLiteral(f.name)) ? f.name.text : '?')).sort();
  }
  const problems: string[] = [];
  const api = Object.keys(schema.events).filter((e) => e.startsWith('api.'));
  for (const e of new Set([...api, ...Object.keys(typed)])) {
    const want = Object.keys(schema.events[e]?.fields ?? {}).sort();
    if (!typed[e]) problems.push(`${CELL_EVENT_TYPE}: CellEvents has no ${e}, which the schema declares`);
    else if (!e.startsWith('api.') || !schema.events[e]) problems.push(`${CELL_EVENT_TYPE}: CellEvents has ${e}, which the schema does not declare`);
    else if (want.join() !== typed[e]!.join()) problems.push(`${CELL_EVENT_TYPE}: ${e} carries ${typed[e]!.join(', ')}; the schema declares ${want.join(', ')}`);
  }
  return problems;
}

export const BOOT_EVENT = 'boot.failed';

/** boot.failed's closed lists as the filter reads them: its units, each unit's stages, and its codes. */
export function bootLists(schema: LogSchema): { units: string[]; stages: Record<string, string[]>; codes: string[] } | string {
  const spec = schema.events[BOOT_EVENT];
  if (!spec) return `${LOG_SCHEMA}: declares no ${BOOT_EVENT}`;
  const { unit, stage, code } = spec.values ?? {};
  if (!Array.isArray(unit) || !Array.isArray(code) || !stage || Array.isArray(stage) || spec.valuesOf?.stage !== 'unit') {
    return `${LOG_SCHEMA}: ${BOOT_EVENT} must list its units and codes, and its stages by unit (valuesOf.stage "unit")`;
  }
  if ([...unit].sort().join() !== Object.keys(stage).sort().join()) return `${LOG_SCHEMA}: ${BOOT_EVENT}'s stages are not listed for exactly its units`;
  return { units: unit, stages: stage, codes: code };
}

/** One place a boot step names a record: its line, and the unit, stage and code it names. */
export interface BootUse { at: string; unit: string; stage: string; code: string }

/**
 * Every boot.failed record one file can write, and every problem with how it names one. A call whose unit, stage or code
 * is not a string literal cannot be checked and fails, as a computed key does in an emitCellEvent call.
 */
export function checkBootText(text: string, file: string, schema: LogSchema): { problems: string[]; uses: BootUse[] } {
  const lists = bootLists(schema);
  if (typeof lists === 'string') return { problems: [lists], uses: [] };
  const problems: string[] = [];
  const uses: BootUse[] = [];
  const at = (i: number) => `${file}:${text.slice(0, i).split('\n').length}`;
  const lit = String.raw`\s*(["'])([^"'\n]*)\1\s*`;
  const name = (u: string, s: string, c: string, where: string) => {
    if (!lists.units.includes(u)) problems.push(`${where}: ${u} is not a unit ${BOOT_EVENT} declares`);
    else if (!lists.stages[u]!.includes(s)) problems.push(`${where}: ${BOOT_EVENT} declares no stage ${s} for ${u}`);
    if (!lists.codes.includes(c)) problems.push(`${where}: ${c} is not a code ${BOOT_EVENT} declares`);
    uses.push({ at: where, unit: u, stage: s, code: c });
  };
  // The unit a Python step's refuse() reports as: its one boot_step('<unit>', ...) call.
  const steps = [...text.matchAll(/(?<![\w.])boot_step\(/g)];
  const unitCall = [...text.matchAll(new RegExp(String.raw`(?<![\w.])boot_step\(${lit},`, 'g'))];
  if (steps.length !== unitCall.length || steps.length > 1) problems.push(`${file}: a boot step names its unit once, as boot_step('<unit>', Refused)`);
  const unit = unitCall.length === 1 ? unitCall[0]![2]! : undefined;
  if (unit !== undefined && !lists.units.includes(unit)) problems.push(`${at(unitCall[0]!.index!)}: ${unit} is not a unit ${BOOT_EVENT} declares`);
  for (const m of text.matchAll(/(?<![\w.])refuse\(/g)) {
    if (/def\s+$/.test(text.slice(Math.max(0, m.index! - 8), m.index!))) continue;
    const call = new RegExp(String.raw`^refuse\(${lit},${lit}[,)]`).exec(text.slice(m.index!));
    if (!call) problems.push(`${at(m.index!)}: a refuse() whose stage and code are not string literals`);
    else if (unit === undefined) problems.push(`${at(m.index!)}: refuse() in a file that names no unit with boot_step()`);
    else name(unit, call[2]!, call[4]!, at(m.index!));
  }
  for (const m of text.matchAll(/(?<![\w.])boot_failed\(/g)) {
    if (/def\s+$/.test(text.slice(Math.max(0, m.index! - 8), m.index!))) continue;
    const call = new RegExp(String.raw`^boot_failed\(${lit},${lit},${lit}[,)]`).exec(text.slice(m.index!));
    if (!call) problems.push(`${at(m.index!)}: a boot_failed() whose unit, stage and code are not string literals`);
    else name(call[2]!, call[4]!, call[6]!, at(m.index!));
  }
  for (const m of text.matchAll(/log_filter\.py\s+boot-failed\b([^\n]*)/g)) {
    const args = /^\s+([a-z0-9-]+)\s+([a-z0-9-]+)\s+([a-z0-9-]+)(\s|$)/.exec(m[1]!);
    if (!args) problems.push(`${at(m.index!)}: a boot-failed command whose unit, stage and code are not literal words`);
    else name(args[1]!, args[2]!, args[3]!, at(m.index!));
  }
  return { problems, uses };
}

/** Every unit, stage and code boot.failed declares is one some step uses: a list longer than the code is not closed. */
export function checkBootCoverage(schema: LogSchema, uses: BootUse[]): string[] {
  const lists = bootLists(schema);
  if (typeof lists === 'string') return [lists];
  const problems: string[] = [];
  for (const u of lists.units) {
    for (const s of lists.stages[u]!) {
      if (!uses.some((x) => x.unit === u && x.stage === s)) problems.push(`${LOG_SCHEMA}: ${BOOT_EVENT} declares stage ${s} for ${u}, which no boot step records`);
    }
  }
  for (const c of lists.codes) if (!uses.some((x) => x.code === c)) problems.push(`${LOG_SCHEMA}: ${BOOT_EVENT} declares code ${c}, which no boot step records`);
  return problems;
}

export function gate(repo: string): string[] {
  const schema = JSON.parse(readFileSync(path.join(repo, LOG_SCHEMA), 'utf8')) as LogSchema;
  const roots = [...new Set(Object.values(IMAGES).filter((i) => !i.source).flatMap((i) => i.roots))];
  const ls = spawnSync('git', ['-C', repo, 'ls-files', '-z', '--', ...roots], { encoding: 'utf8' });
  if (ls.status !== 0) return [`git ls-files failed: ${ls.stderr.trim()}`];
  const files = ls.stdout.split('\0').filter((f) => f && CODE.test(f) && !TEST.test(f) && !f.includes('/node_modules/'));
  const problems = files.flatMap((f) => {
    const text = readFileSync(path.join(repo, f), 'utf8');
    return text.includes('emitCellEvent') ? checkText(text, f, schema) : [];
  });
  const image = spawnSync('git', ['-C', repo, 'ls-files', '-z', '--', IMAGE_ROOT], { encoding: 'utf8' });
  if (image.status !== 0) return [`git ls-files failed: ${image.stderr.trim()}`];
  const uses: BootUse[] = [];
  for (const f of image.stdout.split('\0').filter((f) => f && f !== LOG_FILTER && !f.endsWith('.json') && !f.endsWith('.pem'))) {
    const text = readFileSync(path.join(repo, f), 'utf8');
    if (!/boot_step\(|refuse\(|boot_failed\(|boot-failed/.test(text)) continue;
    const r = checkBootText(text, f, schema);
    problems.push(...r.problems);
    uses.push(...r.uses);
  }
  return [...problems, ...checkBootCoverage(schema, uses), ...checkType(readFileSync(path.join(repo, CELL_EVENT_TYPE), 'utf8'), schema)];
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname)) {
  const i = process.argv.indexOf('--repo');
  const problems = gate(i > 0 ? path.resolve(process.argv[i + 1]!) : DEFAULT_REPO);
  for (const p of problems) console.error(p);
  console.error(problems.length ? `log gate: FAIL, ${problems.length} to settle` : 'log gate: PASS');
  process.exit(problems.length ? 1 : 0);
}
