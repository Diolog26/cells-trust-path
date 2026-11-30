/**
 * A reviewer's check of one Guardian app build's entry in Sigstore's public log (plan 5.3), through the one verifier
 * every reader runs (release-log.ts): the entry is in the log, Rekor signed it, its inclusion proof reaches a root the
 * checkpoint names, and it is a hashedrekord over this statement signed by Diolog's release key.
 *
 *   cd apps/key-broker && node --import tsx src/check-app-release.ts \
 *     <app-release.json> <app-release.json.rekor.json> <rekor-public-key.pem> <release-signing-key.pem>
 *
 * It prints the statement's bytes and the entry's index and time as JSON, or exits 1 with what did not hold.
 * apps/iris-mobile/scripts/verify-app-release.sh calls it, and is where a reviewer starts: that script also checks the
 * uploaded IPA's digest and a rebuild's payload digest, which need no key.
 */
import { createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { appReleaseFrom, appReleaseStatement, verifyReleaseEntry, type RekorEntry } from './release-log.ts';

const [statementFile, entryFile, rekorKeyFile, releaseKeyFile] = process.argv.slice(2);
if (!statementFile || !entryFile || !rekorKeyFile || !releaseKeyFile) {
  process.stderr.write('usage: check-app-release.ts <app-release.json> <entry.json> <rekor-public-key.pem> <release-signing-key.pem>\n');
  process.exit(2);
}

try {
  const release = appReleaseFrom(JSON.parse(readFileSync(statementFile, 'utf8')));
  const statement = appReleaseStatement(release);
  const entry = JSON.parse(readFileSync(entryFile, 'utf8')) as RekorEntry;
  const { logIndex, integratedTime } = verifyReleaseEntry(entry, statement,
    createPublicKey(readFileSync(rekorKeyFile)), createPublicKey(readFileSync(releaseKeyFile)));
  process.stdout.write(`${JSON.stringify({ ...release, statement: statement.toString('utf8'), logIndex, integratedTime }, null, 2)}\n`);
} catch (error) {
  process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
  process.exit(1);
}
