/**
 * The environment build gate (decision 2026-11-28-cells-environment). Each sealed workload image's code is scanned for
 * every environment name it reads (env-reads.ts), and the build fails on any name that nothing in the cell accounts
 * for: the image's environment schema, the app chart, the image's own Dockerfile, or the platform. A read whose name
 * is worked out at run time fails too, until the schema declares that file with the names it reads and the file's
 * sha256 as reviewed, so a change to it is looked at again.
 *
 * The schema is measured into the image and published with the trust path, so it carries only what is enforced:
 * names, classes, patterns, fixed values, the unset list and each dynamic read's digest. Why each name is where it is
 * lives beside this gate in env-schema-notes.json, which no image carries, and the gate fails when the two stop
 * covering each other (decision 2026-11-30-cells-export-withholding).
 *
 *   node --import tsx src/env-gate.ts [--repo <checkout>] [--pageindex <checkout>]   # exit 1 on any failure
 *
 * The private index's image is built from another repository (pageindex-node, at the commit `PAGEINDEX_PIN` names), so
 * its code is scanned in a checkout of that commit, which the release passes with --pageindex; without one it fails.
 *
 * registry/release.sh runs it before building an image, so an image is never built from code the schema does not cover.
 */
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { scan, type EnvReads, type Site } from './env-reads.ts';

const here = path.dirname(fileURLToPath(import.meta.url));
export const DEFAULT_REPO = path.resolve(here, '../../../../..');
export const ENV_SCHEMA = 'apps/infra/cells/image/description/root/usr/share/diolog/env-schema.json';
/**
 * Why each name in the schema is where it is. It sits outside the image description, so it is neither measured nor
 * published with the trust path (decision 2026-11-30-cells-export-withholding): the measured schema carries only what
 * a reader enforces, and the gate holds the two to each other.
 */
export const ENV_SCHEMA_NOTES = 'apps/infra/cells/image/env-schema-notes.json';
const CHARTS = 'apps/infra/cells/charts/app/templates';
/** The pageindex-node commit the private index's image is built from (registry/release.sh). */
export const PAGEINDEX_PIN = 'apps/infra/cells/registry/pageindex.json';

/**
 * What each image is built from (registry/release.sh and each Dockerfile's COPY lines): the code it ships, the
 * Dockerfiles whose ENV it carries, and the app chart's templates that run it.
 */
export const IMAGES: Record<string, { roots: string[]; dockerfiles: string[]; charts: string[]; source?: 'pageindex' }> = {
  api: {
    roots: ['apps/api/src', 'libs/shared/src', 'libs/security/src', 'libs/content-schemas/src', 'libs/graphql/src', 'libs/pageindex-client/src', 'apps/studio/vendor/gridmd-plugin/converter'],
    dockerfiles: ['Dockerfile.base', 'Dockerfile'],
    charts: ['api.yaml', 'migrate.yaml'],
  },
  irisWeb: { roots: ['apps/iris-web', 'libs/shared/src', 'libs/content-schemas/src'], dockerfiles: ['apps/iris-web/Dockerfile'], charts: ['iris-web.yaml'] },
  worker: { roots: ['apps/iris/agent', 'apps/iris/worker'], dockerfiles: ['apps/iris/worker/deploy/Dockerfile'], charts: ['worker.yaml'] },
  agent: { roots: ['apps/iris/agent'], dockerfiles: ['apps/iris/deploy/Dockerfile'], charts: ['agent.yaml'] },
  // Its roots and Dockerfile are in the pageindex-node checkout; its chart is this repository's. The bundle serve-cell.ts
  // makes imports every route module, mounted or not, so every source file of both packages is scanned.
  pageindex: { roots: ['pageindex-api/src', 'pageindex-ts/src'], dockerfiles: ['pageindex-api/Dockerfile.cell'], charts: ['pageindex.yaml'], source: 'pageindex' },
};

interface Declared { reads: string[]; sha256: string }
export interface Schema {
  /**
   * `unset`: the names a cell leaves unset, as a list (C-040). The measured schema carries the names alone; what each
   * one would turn on, and why a cell does without it, is in the notes file, which the gate requires.
   */
  images: Record<string, { names: Record<string, unknown>; unset?: string[]; dynamicReads?: Record<string, Declared> }>;
  /** Names the node or the cluster sets in every workload (Kubernetes, the pod identity webhook). Who sets each one is in the notes. */
  platform?: string[];
  cellSecrets?: Record<string, unknown>;
}
/** The reasons, one per name the schema lists without one. Shapes mirror the schema's, so the gate can pair them up. */
export interface Notes {
  about?: string;
  cellSecrets?: Record<string, string>;
  images?: Record<string, { unset?: Record<string, string>; dynamicReads?: Record<string, string> }>;
  platform?: Record<string, string>;
}

const UPPER_NAME = /^[A-Z_][A-Z0-9_]*$/;
/** A reason has to say what a name would turn on and why a cell does without it, which no shorter line does. */
const REASON = 20;

/** The names an app chart template sets, with those of every helper it includes, transitively. */
export function chartNames(repo: string, template: string): Set<string> {
  const helpers = readFileSync(path.join(repo, CHARTS, '_helpers.tpl'), 'utf8');
  const defines = new Map<string, string>();
  for (const m of helpers.matchAll(/\{\{-?\s*define\s+"([^"]+)"\s*-?\}\}([\s\S]*?)\{\{-?\s*end\s*-?\}\}(?=\s*(\{\{-?\s*define|$))/g)) defines.set(m[1]!, m[2]!);
  const names = new Set<string>();
  const seen = new Set<string>();
  const take = (text: string) => {
    for (const m of text.matchAll(/(?:^|[\s{,-])name:\s*"?([A-Z_][A-Z0-9_]*)"?\s*(?:[,}]|$)/gm)) names.add(m[1]!);
    for (const m of text.matchAll(/include\s+"([^"]+)"/g)) {
      if (seen.has(m[1]!) || !defines.has(m[1]!)) continue;
      seen.add(m[1]!);
      take(defines.get(m[1]!)!);
    }
  };
  take(readFileSync(path.join(repo, CHARTS, template), 'utf8'));
  return names;
}

/** The names a Dockerfile's ENV lines set, and its NEXT_PUBLIC_ build arguments, which Next compiles into the build. */
export function dockerfileNames(repo: string, file: string): Set<string> {
  const names = new Set<string>();
  const text = readFileSync(path.join(repo, file), 'utf8').replace(/\\\n/g, ' ');
  for (const line of text.split('\n')) {
    const env = line.match(/^\s*ENV\s+(.*)$/);
    if (env) {
      // `ENV A=1 B=2` or the older `ENV A 1`.
      const pairs = [...env[1]!.matchAll(/([A-Za-z_][A-Za-z0-9_]*)=/g)].map((m) => m[1]!);
      if (pairs.length) pairs.forEach((n) => names.add(n));
      else names.add(env[1]!.trim().split(/\s+/)[0]!);
    }
    const arg = line.match(/^\s*ARG\s+(NEXT_PUBLIC_[A-Z0-9_]+)/);
    if (arg) names.add(arg[1]!);
  }
  return names;
}

export function sha256Of(repo: string, file: string): string {
  return createHash('sha256').update(readFileSync(path.join(repo, file))).digest('hex');
}

export interface Failure { image: string; kind: 'unlisted' | 'dynamic' | 'stale' | 'changed' | 'unexplained'; detail: string; sites: Site[] }

/**
 * Everything the schema and its notes do not say about each other: a name or a dynamic read with no reason, a reason
 * for something the schema no longer lists, and prose where the measured schema takes none. The schema is published
 * with the image, so the reasons live outside it and this is what keeps them honest.
 */
export function explained(schema: Schema, notes: Notes): Failure[] {
  const failures: Failure[] = [];
  const reason = (image: string, what: string, text: unknown, min = REASON) => {
    if (typeof text !== 'string' || text.trim().length < min) {
      failures.push({ image, kind: 'unexplained', detail: `${what} has no reason in ${ENV_SCHEMA_NOTES}: say what it would turn on and why a cell does without it`, sites: [] });
    }
  };
  const stale = (image: string, what: string) => failures.push({ image, kind: 'stale', detail: `${ENV_SCHEMA_NOTES} explains ${what}, which the schema does not list; remove it`, sites: [] });
  reason('schema', `${ENV_SCHEMA_NOTES}'s own about`, notes.about, 40);
  for (const name of Object.keys(schema.cellSecrets ?? {})) reason('schema', `the cell secret ${name}`, notes.cellSecrets?.[name]);
  for (const name of Object.keys(notes.cellSecrets ?? {})) if (!(name in (schema.cellSecrets ?? {}))) stale('schema', `the cell secret ${name}`);
  for (const name of schema.platform ?? []) reason('schema', `the platform name ${name}`, notes.platform?.[name]);
  for (const name of Object.keys(notes.platform ?? {})) if (!(schema.platform ?? []).includes(name)) stale('schema', `the platform name ${name}`);
  for (const [image, entry] of Object.entries(schema.images)) {
    const given = notes.images?.[image] ?? {};
    for (const name of entry.unset ?? []) reason(image, `${name}, the name this image leaves unset,`, given.unset?.[name]);
    for (const name of Object.keys(given.unset ?? {})) if (!(entry.unset ?? []).includes(name)) stale(image, `${name} as unset`);
    for (const file of Object.keys(entry.dynamicReads ?? {})) reason(image, `${file}'s dynamic reads`, given.dynamicReads?.[file]);
    for (const file of Object.keys(given.dynamicReads ?? {})) if (!(file in (entry.dynamicReads ?? {}))) stale(image, `${file}'s dynamic reads`);
    for (const [name, spec] of Object.entries(entry.names)) {
      for (const field of Object.keys((spec ?? {}) as Record<string, unknown>)) {
        if (['why', 'about', 'note', 'notes', 'reason', 'description', 'comment'].includes(field)) {
          failures.push({ image, kind: 'unexplained', detail: `${name} carries ${field} in the measured schema; prose belongs in ${ENV_SCHEMA_NOTES}`, sites: [] });
        }
      }
    }
  }
  for (const image of Object.keys(notes.images ?? {})) if (!(image in schema.images)) stale('schema', `the image ${image}`);
  return failures;
}

/** Everything the gate finds wrong for one image, given its reads. */
export function check(image: string, reads: EnvReads, schema: Schema, accounted: Set<string>, repo: string): Failure[] {
  const failures: Failure[] = [];
  const entry = schema.images[image];
  if (!entry) return [{ image, kind: 'unlisted', detail: `the schema has no image ${image}`, sites: [] }];
  const declared = entry.dynamicReads ?? {};
  if (entry.unset !== undefined && !Array.isArray(entry.unset)) {
    return [{ image, kind: 'unlisted', detail: `${image}'s unset is a map; in the measured schema it is a list of names, with each reason in ${ENV_SCHEMA_NOTES}`, sites: [] }];
  }
  const unset = new Set(entry.unset ?? []);
  for (const n of unset) {
    if (n in entry.names) failures.push({ image, kind: 'unlisted', detail: `${n} is both classified and in unset; keep it in one`, sites: [] });
    if (accounted.has(n)) failures.push({ image, kind: 'unlisted', detail: `${n} is in unset, but the chart or the Dockerfile sets it; remove it from unset`, sites: [] });
  }
  const names = new Map(reads.names);
  for (const [file, sites] of reads.dynamic) {
    const d = declared[file];
    if (!d) { failures.push({ image, kind: 'dynamic', detail: `${file} reads names worked out at run time: ${sites.map((s) => `${s.line}: ${s.what}`).join('; ')}`, sites }); continue; }
    const now = sha256Of(repo, file);
    if (now !== d.sha256) failures.push({ image, kind: 'changed', detail: `${file} has changed since its dynamic reads were reviewed (sha256 ${now}); check what it reads and record the new digest`, sites });
    for (const n of d.reads) names.set(n, [...(names.get(n) ?? []), { file, line: sites[0]!.line }]);
  }
  for (const file of Object.keys(declared)) {
    if (!reads.dynamic.has(file)) failures.push({ image, kind: 'stale', detail: `${file} is declared as reading names at run time and no longer does; remove its entry`, sites: [] });
  }
  for (const n of unset) {
    if (!names.has(n)) failures.push({ image, kind: 'stale', detail: `${n} is in unset and the image no longer reads it; remove it`, sites: [] });
  }
  for (const [name, sites] of [...names].sort(([a], [b]) => a.localeCompare(b))) {
    if (!UPPER_NAME.test(name) && !(name in entry.names)) continue; // a lower-case key on an env-like object is not an environment name
    if (name in entry.names || unset.has(name) || accounted.has(name) || (schema.platform ?? []).includes(name)) continue;
    failures.push({ image, kind: 'unlisted', detail: `${name} is read and nothing in the cell accounts for it: give it a class in ${ENV_SCHEMA}, or add it to the image's unset list to leave it unset`, sites });
  }
  return failures;
}

/** The commit a checkout has checked out, and whether it has changes beside it. */
function checkoutAt(dir: string): { head: string; dirty: boolean } | null {
  const run = (...args: string[]) => spawnSync('git', ['-C', dir, ...args], { encoding: 'utf8' });
  const head = run('rev-parse', 'HEAD');
  if (head.status !== 0) return null;
  return { head: head.stdout.trim(), dirty: run('status', '--porcelain').stdout.trim() !== '' };
}

/**
 * Every image's failures; `only` limits it to some images. An image built from another repository is scanned in the
 * checkout `sources` names for it, which must be clean and at the commit the pin names.
 */
export function gate(repo = DEFAULT_REPO, sources: { pageindex?: string } = {}, only?: string[]): Failure[] {
  const schema = JSON.parse(readFileSync(path.join(repo, ENV_SCHEMA), 'utf8')) as Schema;
  const notes = JSON.parse(readFileSync(path.join(repo, ENV_SCHEMA_NOTES), 'utf8')) as Notes;
  const failures: Failure[] = explained(schema, notes).filter((f) => !only || f.image === 'schema' || only.includes(f.image));
  for (const [image, spec] of Object.entries(IMAGES)) {
    if (only && !only.includes(image)) continue;
    let base = repo;
    if (spec.source) {
      const dir = sources[spec.source];
      if (!dir) { failures.push({ image, kind: 'unlisted', detail: `${image} is built from another repository; pass a checkout of it with --${spec.source}`, sites: [] }); continue; }
      const pin = JSON.parse(readFileSync(path.join(repo, PAGEINDEX_PIN), 'utf8')) as { commit: string };
      const at = checkoutAt(dir);
      if (!at || !at.head.startsWith(pin.commit) || at.dirty) {
        failures.push({ image, kind: 'unlisted', detail: `${dir} is not a clean checkout of ${pin.commit}, the commit ${PAGEINDEX_PIN} pins (at ${at?.head.slice(0, 12) ?? 'no commit'}${at?.dirty ? ', with changes' : ''})`, sites: [] });
        continue;
      }
      base = dir;
    }
    const accounted = new Set<string>();
    for (const t of spec.charts) for (const n of chartNames(repo, t)) accounted.add(n);
    for (const f of spec.dockerfiles) for (const n of dockerfileNames(base, f)) accounted.add(n);
    failures.push(...check(image, scan(base, spec.roots), schema, accounted, base));
  }
  return failures;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const i = process.argv.indexOf('--repo');
  const repo = i > 0 ? path.resolve(process.argv[i + 1]!) : DEFAULT_REPO;
  const j = process.argv.indexOf('--pageindex');
  const failures = gate(repo, j > 0 ? { pageindex: path.resolve(process.argv[j + 1]!) } : {});
  for (const f of failures) {
    const where = f.sites.slice(0, 3).map((s) => `${s.file}:${s.line}`).join(', ');
    console.error(`${f.image}: ${f.kind}: ${f.detail}${where ? ` (${where}${f.sites.length > 3 ? `, and ${f.sites.length - 3} more` : ''})` : ''}`);
  }
  console.error(failures.length ? `env gate: FAIL, ${failures.length} to settle` : 'env gate: PASS, every name the images read is accounted for');
  process.exit(failures.length ? 1 : 0);
}
