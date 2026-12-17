// Each map is populated by verify() while authenticating an entire edition history.
// The owner is the digest of the signed original allocation, including the issuer.
export function compareVerifiedHistories(first, second) {
  for (const [issuer, credential] of second.credentials) {
    if (first.credentials.has(issuer) && first.credentials.get(issuer) !== credential)
      throw Error("Recording credential changed under the same signing key. These histories cannot be compared under one credential.");
  }
  let conflicts = 0, shared = 0;
  for (const [marker, owner] of second.owners) {
    if (!first.owners.has(marker)) continue;
    if (first.owners.get(marker) === owner) shared++;
    else conflicts++;
  }
  return {conflicts, shared};
}
