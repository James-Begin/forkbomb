import type { MatchEvent } from "../types.js";

type Sink = (event: MatchEvent) => void;

const sinks = new Map<string, Set<Sink>>();
const history = new Map<string, MatchEvent[]>();

export function subscribe(matchId: string, sink: Sink): () => void {
  let set = sinks.get(matchId);
  if (!set) {
    set = new Set();
    sinks.set(matchId, set);
  }
  set.add(sink);
  for (const past of history.get(matchId) ?? []) sink(past);
  return () => {
    set?.delete(sink);
    if (set && set.size === 0) sinks.delete(matchId);
  };
}

export function publish(event: MatchEvent): void {
  const log = history.get(event.matchId) ?? [];
  log.push(event);
  if (log.length > 1200) log.splice(0, log.length - 1200);
  history.set(event.matchId, log);
  for (const sink of sinks.get(event.matchId) ?? []) sink(event);
}

export function replay(matchId: string): MatchEvent[] {
  return history.get(matchId) ?? [];
}

export function forget(matchId: string): void {
  history.delete(matchId);
  sinks.delete(matchId);
}
