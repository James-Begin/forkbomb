export function verdictLine(accepted: boolean, reason?: string): string {
  if (accepted) return "flag verified, credit posted";
  return reason === "stale" ? "flag is from an earlier round" : "flag did not match the live target";
}
