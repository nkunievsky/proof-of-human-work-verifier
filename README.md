# Proof of Human Work · Certificate verifier

[**Verify a certificate**](https://nkunievsky.github.io/proof-of-human-work-verifier/) · [**Compare two allocations**](https://nkunievsky.github.io/proof-of-human-work-verifier/#compare) · [**Authenticate issuer**](https://nkunievsky.github.io/proof-of-human-work-verifier/#authenticate) · [**Install the VS Code extension**](https://github.com/nkunievsky/proof-of-human-work-vscode)

This repository hosts the public browser verifier for Proof of Human Work. It runs on GitHub Pages. Select a certificate to check its signed evidence. Include its distributed PDF to check the document match. Select local files or enter direct HTTPS links that permit browser access. For a large certificate, download it and select the local file.

New exports include the issuer’s public signing key. Select the certificate and PDF for a standard check. A valid signature shows that the evidence matches the included key. To establish whose key it is, use **Authenticate issuer** with a public key from an independent source.

## Direct GitHub witness

The verifier accepts a [separately pinned WebRTC Files workflow](https://github.com/nkunievsky/paper-presence-witness-probe/blob/6173de155ddf4c84259ee24ebfa556c782d4c758/.github/workflows/direct-files.yml) for Gemini, OpenAI and Claude. Both GitHub attestations must identify that revision, the same hosted run and the same witness. The comparison must still satisfy the provider-specific proof and signature checks. The browser needs neither a WebRTC connection nor a GitHub login. Previously supported workflow pins remain available for older certificates.

## OpenAI and Claude file comparisons

The browser recognizes two experimental file protocols for large LaTeX revisions. It checks the [approved workflow](https://github.com/nkunievsky/paper-presence-witness-probe/blob/ce4935004b94fc321ba31daf5a920e2409808d99/.github/workflows/provider-files.yml), both GitHub attestations, ordered witness signatures and the proof against both signed manuscript commitments. The provider can read the manuscripts. File IDs, sizes and execution metadata can be visible to readers. The API key and source hashes remain private.

| Mode | Evidence checked by the reader | Remaining provider assumption |
| --- | --- | --- |
| OpenAI Files | Five exchanges cover two file records, a fresh workspace with a fixed hash check, readiness of that workspace and an affirmative Responses judgment on the same IDs. | [Workspace readiness](https://developers.openai.com/api/docs/guides/agents-api/environments/prewarmed) requires successful setup. OpenAI supplies no separate command exit receipt. File IDs must resolve consistently at inference. |
| Claude Files | Four exchanges cover the exact [hosted tool](https://platform.claude.com/docs/en/agents-and-tools/tool-use/code-execution-tool) command, successful result and hashes, two generated file records and an affirmative judgment on those copies in order. | Anthropic faithfully executes the tool and preserves the output bytes through inference. |

The reader rejects local witness evidence for independent comparisons. A verified judgment records what the provider returned. Readers still decide whether the revisions belong together.

## Gemini Files continuity

New LaTeX editions sign a salted commitment to the selected entry path and a salted commitment to the digest of its consolidated source. These accompany the existing signed snapshot, archive and final PDF hashes. The registry attests to the build. No compilation proof is implied.

For a Gemini Files comparison the browser requires the [approved workflow revision](https://github.com/nkunievsky/paper-presence-witness-probe/blob/09cc610a9f634874725e8d76beea3fe625e670c9/.github/workflows/gemini-files.yml) on a GitHub-hosted runner. It checks both attestation bundles, the same ephemeral signing key and five ordered signed TLS session records. The reader rebuilds a Noir program to verify both digest commitments, four matching file metadata reads and the intervening positive judgment under the prescribed prompt and model. Each later request includes a digest of the preceding signed session.

The certificate discloses provider file IDs, file sizes and comparison dates. Manuscripts, source digests, salts and API credentials remain private from the reader. Google receives both manuscripts. The check assumes Gemini reads the same file versions it reports in the bracketing metadata. The older inline policy and its separate workflow pin remain available for existing chains.

## Reading certificate.json

The PDF and one `certificate.json` travel together. In a new single-author export, expand `document.payload` to see three groups.

| Group | What a reader finds |
| --- | --- |
| `layer_1` | Credited seconds, overlap markers (`nullifiers`), timestamp proofs, camera checks and the recorder’s passive liveness summary. |
| `layer_2` | Estimated active time, modeled duration and proofs of the activity calculation. |
| `layer_3` | Version history, the source commitment used for the comparison when available, and continuity evidence for a linked edition. An empty `history` means no earlier time was carried forward. |

A camera slot describes one scheduled window. A proved compact window checks three committed sets of face candidates. The proof checks the detection rule on those candidates. The recorder supplies the candidate lists and the passive liveness assessment. Neither establishes who sat at the computer.

The `objects` section holds the proof data, indexed by SHA-256 digest so a repeated proof can be stored once. Very large exports can also store signed index pages here. Keep the file intact, including its line breaks. The reader can then process one record at a time.

The signed `evidence_layout` value `pohw-layers-v1` specifies the grouping. Before checking the signature, PDF binding or chain, the reader puts each permitted field back at its original level in the canonical payload and repeats this for grouped predecessor and base certificates. It rejects missing layers, duplicated fields and evidence in the wrong group. The portable file keeps the original proof and signature bytes. Earlier signed editions retain their original fields.

## Verify one edition

The reader checks the registry signature, required camera evidence and proofs under the edition’s policy. Supported revision chains also require the browser’s approved GitHub witness evidence. A personal-test chain cannot earn the hosted-witness result.

## Authenticate issuer

1. Obtain the signing key through a channel you already trust, such as an institutional directory or a previously confirmed address. Authors can use **Proof of Human Work: Export Issuer Public Key** on the issuing Mac. Share only the exported public file.
2. Open [Authenticate issuer](https://nkunievsky.github.io/proof-of-human-work-verifier/#authenticate). Select the certificate, the independent public key file and, optionally, the exact PDF.
3. Check the result. An issuer match binds the evidence to that key. It cannot identify the person in the camera frames. An incorrect key fails verification even when the embedded key would work.

After authenticating a supported v1 portable certificate, choose **Download self-contained certificate** to add the public key locally. The original URL and hosted files stay unchanged. A PDF that linked to the old certificate still points there.

The v2 portable format adds an `issuer` record before `document`. Its only fields are `registry_id` and the Ed25519 `public_key`. The reader checks the registry ID against the signed payload and uses the key for all required signatures, including a signed page index when present. It retains the project key for older project certificates and rejects an embedded key that conflicts with that pin. External credential requirements and the reader’s proof verification keys remain independent of this record.

### Camera evidence

The reader checks the three committed YuNet candidate lists in each proved window using `circuits/camera-compact-v2.wasm`. The detection threshold is 0.70. The local recorder runs MiniFASNet V2 at a liveness threshold of 0.80. The reader checks that the signed screening report covers every credited second. The camera proof does not independently establish image capture, liveness or identity.

### Checking private recording dates

For the original private calendar policy the verifier reconstructs the ordered, undated record of credited seconds and camera checkpoints. It checks the older private guest or the newer pair of fixed-key proofs as required by each chunk. In the fast format the verifier checks Open TSA signatures against the signed digests directly. The proofs bind those digests to the exact hidden recording data and deadlines. An observer with the original timestamp token can recognize its signature.

Keep `calendar-proof.js`, `circuits/calendar-time.wasm`, `circuits/calendar-camera.key` and `circuits/calendar-clock.key` alongside the rest of the offline reader. Older dated certificates retain their original disclosures.

### FreeTSA and Open TSA receipts in 0.7.50

A full-coverage calendar record may use either authority for each camera or time checkpoint. For a row with a FreeTSA receipt, the reader checks the P-384 signature on the SHA-512 digest from the corresponding private proof. It verifies Open TSA receipts in the same row with the original RSA and SHA-256 checks. The authority keys and circuit fingerprints come from the reader. The original dated receipts remain private.

Keep `freetsa.bundle.js`, `circuits/calendar-camera_free.key` and `circuits/calendar-clock_free.key` with the other reader assets for offline checks. Rebuild the P-384 module with `npm run bundle:freetsa` from `build/`. Source and lockfile pin `@noble/curves` 1.9.7. Its license and that of its hash dependency are in `continuity/licenses/`.

### Full time coverage in 0.7.47

For each contribution using `private-calendar-full-mac-v3`, the reader verifies all timestamped time batches, all overlap markers and every accepted camera checkpoint timestamp. Only the three-frame face checks are sampled. One delay proof determines the camera selection when sampling saves at least five checks. Short contributions check all eligible windows without a puzzle. The reader rejects marker-only rows in this profile and retains the original coverage rules for each older edition.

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

Choose **Compare allocations** and provide two certificates from the same registry. No separate credential file is required by default. Each PDF is optional. A supplied PDF must match its certificate. Either self-contained certificate can supply the common public key for a compatible older export. If both lack the key, the verifier needs a known registry key or one you supply.

The reader verifies both signatures and proofs before comparing per-second markers across the histories, including signed ancestor allocations and team contributions. The result reports the document match separately for each paper.

| Result | Interpretation |
| --- | --- |
| Shared signed allocation | The same marker belongs to the same authenticated allocation in both histories. This includes rechecking the same edition or inheriting a common ancestor. |
| Overlapping allocations | The same marker belongs to distinct signed allocations. The report counts these conflicting seconds. |
| No overlapping allocations found | The histories cover the same recording credentials and no marker belongs to distinct allocations. |
| Cannot rule out overlap | Some recording credentials are missing or the contributing devices differ. |
| Verification incomplete | A supplied edition or a required trust or evidence check failed. There is no completed comparison verdict. |

To check the credentials against an independent source, enable **Require an independently pinned recording credential for every allocation** under **Verification options** and select the trusted recording credential JSON under **Registry and recording credential**. This optional check requires a match for every credited contributor. Separate identities and undisclosed certificates limit what a reader can detect. Estimated active time is distinct from recorded seconds.

## Running locally

Serve this directory over localhost, for example with `python3 -m http.server 8000 --bind 127.0.0.1`, then open `http://127.0.0.1:8000/`. Use a current browser with WebCrypto, WebAssembly and Web Workers. Selected local files stay in the browser. Link mode fetches the requested files from their hosts. Large continuity circuits may require an additional integrity-checked public CRS download.

The shipped reader assets target the extension’s 0.7.37 verification policies. The UI is in `index.html`, `app.js` and `style.css`. The worker in `worker.js` orchestrates verification, `verify.js` validates editions and histories, and `compare.mjs` compares authenticated marker ownership. Run `node tests/comparison.mjs` for the distinction between shared history and conflicting allocations. Distribution licenses are collected in [Third-party notices](THIRD_PARTY.md).
