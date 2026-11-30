/**
 * The model-logging guard (docs/plans/cells-master-key.md 3.4). Bedrock's model invocation logging is one setting per
 * account and region, in Diolog's account, and records every prompt and answer when it is on. For a company that holds
 * its own key, the broker checks it every polling interval in each region the cell's model calls use, and reads
 * CloudTrail's event history for any change to it since the last check. On either, or on a check it cannot make, it
 * trips: it serves no more data keys, so the Guardian stops, and it writes the reason to the key-use log, which the
 * company's admins read. A tripped guard stays tripped until the process is restarted by a person who has looked.
 *
 * This detects a toggle made between two checks after the fact; it does not prevent one, and the pages say so.
 */

/** The CloudTrail events that turn logging on, change where it goes, or turn it off (an on-then-off leaves only these). */
export const LOGGING_EVENTS = ['PutModelInvocationLoggingConfiguration', 'DeleteModelInvocationLoggingConfiguration'] as const;
/** How far back each check reads CloudTrail's history: twice its documented delivery delay. */
export const LOOKBACK_MS = 30 * 60_000;

export interface ModelLoggingDeps {
  now(): number;
  /** Whether model invocation logging is configured in the region (GetModelInvocationLoggingConfiguration). */
  loggingConfigured(region: string): Promise<boolean>;
  /** CloudTrail event history in the region for the event since the time (LookupEvents). */
  events(region: string, eventName: string, since: Date): Promise<Array<{ eventTime: Date; eventName: string }>>;
  log(entry: Record<string, unknown>): void;
}

export function createModelLoggingGuard(config: { cellId: string; regions: string[] | (() => string[]); startedAt: number }, deps: ModelLoggingDeps) {
  // A v2 cell's regions come from the company's verified chain head, read again at each check (decision
  // 2026-11-30-cells-v2-settings); a region list that cannot be read trips the guard rather than checking fewer.
  const regions = typeof config.regions === 'function' ? config.regions : () => config.regions as string[];
  const valid = (rs: string[]) => rs.length > 0 && rs.every((r) => /^[a-z]{2}(-[a-z]+)+-\d$/.test(r));
  if (typeof config.regions !== 'function' && !valid(config.regions)) throw new Error('the guard checks at least one AWS region');
  let tripped: string | null = null;
  // CloudTrail delivers an event up to about fifteen minutes after it happens, so each check reads a fixed window of
  // thirty minutes back from now, which also covers the stretch before the process started; a window that moved up to
  // the last check would miss an event delivered late. Any hit trips, so reading one twice costs nothing.
  const since = () => new Date(deps.now() - LOOKBACK_MS);

  function trip(reason: string): void {
    if (tripped) return;
    tripped = reason;
    deps.log({ event: 'model-logging-tripped', cell: config.cellId, reason, at: new Date(deps.now()).toISOString() });
  }

  return {
    /** Null while keys may be served; otherwise why not. */
    reason(): string | null {
      return tripped;
    },
    /** One check of every region; trips on logging configured, on a change to it, or on a check that fails. */
    async check(): Promise<void> {
      if (tripped) return;
      const from = since();
      let rs: string[];
      try {
        rs = regions();
      } catch (error) {
        return trip(`the regions to check could not be read: ${error instanceof Error ? error.message : String(error)}`);
      }
      if (!valid(rs)) return trip('the regions to check are not AWS regions');
      for (const region of rs) {
        try {
          if (await deps.loggingConfigured(region)) return trip(`model invocation logging is configured in ${region}`);
          for (const name of LOGGING_EVENTS) {
            const hits = await deps.events(region, name, from);
            if (hits.length) return trip(`${name} was called in ${region} at ${hits[0]!.eventTime.toISOString()}`);
          }
        } catch (error) {
          return trip(`the logging check in ${region} could not be made: ${error instanceof Error ? error.message : String(error)}`);
        }
      }
    },
  };
}
