/**
 * Which signing key, if any, a handoff may use.
 *
 * `handoffSecret` is readable in every preview pod, so a token signed with it
 * proves nothing on a prod pod: anyone with access to a preview could forge
 * one for any user. Prod pods therefore never accept it, on any host. Extra
 * prod hosts (`prodAliases`) use `prodHandoffSecret`, which previews don't have.
 */
export interface HandoffPolicyOptions {
  redirectUri: string;
  prodAuthOrigin?: string;
  handoffSecret: string;
  prodAliases?: string[];
  prodHandoffSecret?: string;
}

function prodOnlySecret(o: HandoffPolicyOptions): string | null {
  // Reusing the preview secret here would reopen the hole.
  if (!o.prodHandoffSecret || o.prodHandoffSecret === o.handoffSecret) return null;
  return o.prodHandoffSecret;
}

export function isProdAlias(host: string, o: HandoffPolicyOptions): boolean {
  const h = host.toLowerCase();
  return (o.prodAliases ?? []).some((a) => a.toLowerCase() === h);
}

/** Key for a handoff to `targetHost`, or null when it can't be signed safely. */
export function signingSecretFor(
  targetHost: string,
  o: HandoffPolicyOptions,
): string | null {
  return isProdAlias(targetHost, o) ? prodOnlySecret(o) : o.handoffSecret;
}

/** Key to verify a handoff received on `host`, or null to refuse it outright. */
export function acceptedSecretFor(
  host: string,
  o: HandoffPolicyOptions,
): string | null {
  if (host.toLowerCase() === new URL(o.redirectUri).host) return null;
  // Only preview pods have prodAuthOrigin. Decided per pod rather than by the
  // Host header alone, so an unexpected host on a prod pod is refused too.
  if (o.prodAuthOrigin) return o.handoffSecret;
  return isProdAlias(host, o) ? prodOnlySecret(o) : null;
}
