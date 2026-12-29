// Inverse of backend/certificate_layout.py. Restore the exact signed payload
// before checking signatures, PDF links, continuity, proofs or overlaps.
const groups = {
  layer_1: ["credited_seconds","validator_policy","passive_liveness","camera_requirement",
    "camera_audit","scoped_time","nullifiers"],
  layer_2: ["engagement","sampled_activity"],
  layer_3: ["history","continuity","judge_source", "manuscript_binding"]
};
const record = value => value && typeof value === "object" && !Array.isArray(value);
const fail = () => { throw Error("Invalid certificate evidence layout."); };

function signedDocument(document) {
  const p = document?.payload;
  if (!record(p)) return document;
  const names = Object.keys(p).filter(k=>k.startsWith("layer_"));
  if (!Object.hasOwn(p,"evidence_layout") && !names.length) return document;
  if (p.evidence_layout !== "pohw-layers-v1" || p.kind !== "attendance-allocation-v1" ||
      "abstract_proofs" in p || "visible_abstract" in p || names.length !== 3) fail();
  for (const [name,fields] of Object.entries(groups)) {
    const layer = p[name];
    if (!record(layer) || fields.some(k=>Object.hasOwn(p,k)) ||
        Object.keys(layer).some(k=>!fields.includes(k))) fail();
    Object.assign(p,layer);
    delete p[name];
  }
  if (!["credited_seconds","nullifiers","validator_policy","passive_liveness"].every(k=>Object.hasOwn(p,k)) ||
      !record(p.engagement) || !Array.isArray(p.history)) fail();
  if ("continuity" in p) {
    if (!record(p.continuity)) fail();
    for (const key of ["parent","base_certificate"]) {
      if (key in p.continuity) signedDocument(p.continuity[key]);
    }
  }
  return document;
}

export function parseDocument(text) {
  const doc = JSON.parse(text);
  if (doc?.payload?.evidence_layout) {
    // JSON.parse silently keeps the last duplicate key. Count the encoded
    // member names outside strings and require every one to have survived.
    let keys = 0, quoted = false;
    for (let i=0;i<text.length;i++) {
      const c=text[i];
      if (quoted && c==="\\") i++;
      else if (c==='"') quoted=!quoted;
      else if (!quoted && c===":") keys++;
    }
    function count(value) {
      if (Array.isArray(value)) {
        for (const item of value) count(item);
      } else if (record(value)) {
        for (const key of Object.keys(value)) {
          keys--;
          count(value[key]);
        }
      }
    }
    count(doc);
    if (keys !== 0) fail();
  }
  return signedDocument(doc);
}
