# Proof of Human Work · Certificate verifier

[**Verify a certificate**](https://nkunievsky.github.io/proof-of-human-work-verifier/) · [**Compare two allocations**](https://nkunievsky.github.io/proof-of-human-work-verifier/#compare) · [**Install the VS Code extension**](https://github.com/nkunievsky/proof-of-human-work-vscode)

This repository hosts the public browser verifier for Proof of Human Work. It runs on GitHub Pages. Select a certificate to check its signed evidence. Include its distributed PDF to check the document match. Select local files or enter direct HTTPS links that permit browser access. Extension 0.7.38 and later export one self-contained certificate.json. Older split exports still use their adjacent proof files. For a large certificate, download it and select the local file.

## Verify one edition

The reader checks the registry signature, required camera evidence and proofs under the edition’s policy. Supported revision chains also require the browser’s approved GitHub witness evidence. A personal-test chain cannot earn the hosted-witness result. The default public key identifies the project registry. Supply a public key obtained independently when checking an edition from another issuer.

### Camera evidence

For earlier dated certificates, the verifier checks the signed chain and timestamps for all accepted camera windows. Short exports from 0.7.40 can limit face proofs to windows with credited seconds. The verifier reconstructs this set from each device's time checkpoints and checks an additional complete window if needed for partial minutes. Long sampled histories still require a verified delay puzzle. Older exhaustive certificates require proofs for every accepted window.

### Checking private recording dates

For the original private calendar policy the verifier reconstructs the ordered, undated record of credited seconds and camera checkpoints. It checks the older private guest or the newer pair of fixed-key proofs as required by each chunk. In the fast format the verifier checks Open TSA signatures against the signed digests directly. The proofs bind those digests to the exact hidden recording data and deadlines. An observer with the original timestamp token can recognize its signature.

Keep `calendar-proof.js`, `circuits/calendar-time.wasm`, `circuits/calendar-camera.key` and `circuits/calendar-clock.key` alongside the rest of the offline reader. Older dated certificates retain their original disclosures.

### Paired private audits in 0.7.46

For each contributing device the reader checks a marker for every credited second. On long histories one delay proof determines separate samples of eligible camera windows and individual credited seconds. The reader replays both draws, checks the timestamp proofs for every selected row, verifies the required camera proofs and checks the remaining ledger proofs. Short histories can check both populations in full and skip the puzzle.

The results distinguish direct timestamp coverage from overlap coverage. For each sampled population the draw targets at least 95% detection in one fixed attempt if at least 1% of entries would fail. A new attempt is possible at additional computational cost. The test does not establish who was in front of the camera. Recording minutes remain hidden. Relative work patterns, totals and stable markers remain visible.

For offline checks keep `paired-audit.js`, `calendar-proof.js`, `circuits/calendar-ledger.key`, the other calendar keys and WebAssembly files with the reader.

### Checking second allocations

Starting with extension 0.7.41, a timestamped checkpoint can use one proof for up to 60 credited seconds. Each second retains its own marker for overlap comparisons. The verifier checks the recording credential, timestamp, marker order and proof. It selects the verification key for 8, 30 or 60 seconds and checks the key's SHA-256 fingerprint. Older certificates that split a checkpoint into blocks of eight seconds remain supported.

For offline verification, keep `circuits/scoped.key`, `circuits/scoped-30.key` and `circuits/scoped-60.key` with the matching verifier scripts.

### Private activity in 0.7.39

For the new Mac profile, the verifier checks the timestamps covering the activity commitments, reconstructs the window schedule, and verifies the private HMM calculation using the reader’s pinned verification key. The result distinguishes recording-time commitments from earlier activity proofs. A valid proof establishes the score for those counts. Input origin, attention and research relevance remain outside this check. The verifier receives no private count vectors.

## Compare two histories

Choose **Compare allocations** and provide two certificates from the same registry. Each PDF is optional. A supplied PDF must match its certificate. The result reports the document-match status separately for each paper. The reader verifies each independently before reporting a comparison. It matches disclosed per-second markers across both histories, including signed ancestor allocations and team contributions.

| Result | Interpretation |
| --- | --- |
| Shared signed allocation | The same marker belongs to the same authenticated allocation in both histories. This includes rechecking the same edition or inheriting a common ancestor. |
| Overlapping allocations | The same marker belongs to distinct signed allocations. The report counts these conflicting seconds. |
| No conflicting markers found | The reader found no conflicting marker in the two supplied histories under the selected policy. |
| Verification incomplete | A supplied edition or a required trust or evidence check failed. There is no completed comparison verdict. |

Strict comparison requires independent credential pins for all credited contributors. Select the trusted recording credential JSON under **Registry and recording credential**. The optional marker-only policy reports only what the disclosed markers show. Separate identities and undisclosed certificates limit what a reader can detect. Estimated active time is distinct from recorded seconds.

## Running locally

Serve this directory over localhost, for example with `python3 -m http.server 8000 --bind 127.0.0.1`, then open `http://127.0.0.1:8000/`. Use a current browser with WebCrypto, WebAssembly and Web Workers. Selected local files stay in the browser. Link mode fetches the requested files from their hosts. Large continuity circuits may require an additional integrity-checked public CRS download.

The shipped reader assets target the extension’s 0.7.37 verification policies. The UI is in `index.html`, `app.js` and `style.css`. The worker in `worker.js` orchestrates verification, `verify.js` validates editions and histories, and `compare.mjs` compares authenticated marker ownership. Run `node tests/comparison.mjs` for the distinction between shared history and conflicting allocations. Distribution licenses are collected in [Third-party notices](THIRD_PARTY.md).
