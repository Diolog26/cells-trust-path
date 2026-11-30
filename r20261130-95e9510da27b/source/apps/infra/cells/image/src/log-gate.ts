/**
 * The log build gate (decision 2026-11-30-cells-log-filter), beside the environment gate. The node's log shipper passes
 * only the events the image's log schema declares, so a release whose code emits an event or a field the schema does
 * not declare would lose it silently on every node. This gate fails that release instead:
 *
 *   - every `emitCellEvent(...)` call in this repository's image code names a declared event as a string literal, with
 *     an object literal whose every property is one of that event's fields (a spread or a computed key fails);
 *   - the API's CellEvents type (apps/api/src/modules/logging/cell-event.ts) names exactly the schema's API events,
 *     each with exactly its fields, so the type and the schema cannot drift apart.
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
const CODE = /\.(c|m)?[jt]sx?$/;
const TEST = /(\.|\/)(spec|test)\.[cm]?[jt]sx?$|\/__tests__\/|\/test\//;

export interface LogSchema { events: Record<string, { fields: Record<string, string> }> }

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
  return [...problems, ...checkType(readFileSync(path.join(repo, CELL_EVENT_TYPE), 'utf8'), schema)];
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname)) {
  const i = process.argv.indexOf('--repo');
  const problems = gate(i > 0 ? path.resolve(process.argv[i + 1]!) : DEFAULT_REPO);
  for (const p of problems) console.error(p);
  console.error(problems.length ? `log gate: FAIL, ${problems.length} to settle` : 'log gate: PASS');
  process.exit(problems.length ? 1 : 0);
}
