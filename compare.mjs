// Each map is populated by verify() while authenticating an entire edition history.
// The owner is the digest of the signed original allocation, including the issuer.
export function compareVerifiedHistories(first, second) {
  // Missing proof coverage or different contributors limit a negative finding.
  // Still report any matching markers assigned to distinct allocations.
  let incomplete = Boolean(first.missingCredential || second.missingCredential ||
    !first.credentials.size || first.credentials.size !== second.credentials.size);
  for (const [issuer, credential] of second.credentials) {
    if (!first.credentials.has(issuer)) incomplete = true;
    else if (first.credentials.get(issuer) !== credential)
      throw Error("Recording credential changed under the same signing key. The verifier cannot rule out overlap between these histories.");
  }
  let conflicts = 0, shared = 0;
  for (const [marker, owner] of second.owners) {
    if (!first.owners.has(marker)) continue;
    if (first.owners.get(marker) === owner) shared++;
    else conflicts++;
  }
  return {conflicts, shared, incomplete};
}
