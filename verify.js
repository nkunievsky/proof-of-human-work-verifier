import {fullPolicy,pairedPolicy,coverage} from "./paired-audit.js?v=calendar-050";
import {isCalendar,verifyCalendar} from "./calendar-proof.js?v=camera-069";
import {proofText} from "./proof-objects.js";
import {isolatedCameraScope,isolatedCameraRequirement} from './camera.js?v=camera-069';
import {isPrivateTime,sampledTimePolicy} from './private-time.mjs';
import { padPolicy, policy, model } from "./policies.js?v=camera-069";
import {compactV2} from "./map-receipt.mjs?v=camera-069";

export const defaultTrust = {
  registry_id: "94293088-5a7f-436b-8644-b5bf61d0bf8f",
  public_key: "5609e907aac6e9feede098da7a54c7670eb381eb35125ebf98869d4d8fafcb12"
};
const text = new TextEncoder();
const decoder = new TextDecoder("utf-8",{fatal:true});
const digestPattern = /^[0-9a-f]{64}$/;
const integer = n => Number.isSafeInteger(n) && n >= 0;
function check(ok, message) { if (!ok) throw Error(message); }
function same(a,b) { return canonical(a) === canonical(b); }
export function canonical(v) {
  if (Array.isArray(v)) return "[" + v.map(canonical).join(",") + "]";
  if (v !== null && typeof v === "object") return "{" + Object.keys(v).sort().map(k => canonical(k)+":"+canonical(v[k])).join(",") + "}";
  return JSON.stringify(v).replace(/[\x7f-\uffff]/g, c => "\\u" + c.charCodeAt(0).toString(16).padStart(4,"0"));
}
function hex(bytes) { return Array.from(bytes,b => b.toString(16).padStart(2,"0")).join(""); }
async function sha(bytes) { return hex(new Uint8Array(await crypto.subtle.digest("SHA-256",bytes))); }
const hashObject = value => sha(text.encode(canonical(value)));
export async function signature(publicKey, sig, body) {
  check(typeof publicKey === "string" && digestPattern.test(publicKey) && typeof sig === "string" && /^[0-9a-f]{128}$/.test(sig), "Invalid Ed25519 key or signature format.");
  const bytes = value => Uint8Array.from(value.match(/../g),v => parseInt(v,16));
  let key;
  try { key = await crypto.subtle.importKey("raw",bytes(publicKey),"Ed25519",false,["verify"]); }
  catch { throw Error("This browser could not open the Ed25519 key. Try a current browser."); }
  check(await crypto.subtle.verify("Ed25519",key,bytes(sig),text.encode(canonical(body))),"The signature does not match the trusted registry key or signed data.");
}
async function matchPDF(pdf, cert, trust) {
  const p = cert.payload;
  check(new TextDecoder().decode(pdf.subarray(0,5)) === "%PDF-", "The selected document has no PDF header. Use the PDF file itself.");
  if (await sha(pdf) === p.pdf_sha256) return "Original certified PDF";
  const marker = "\n%PaperPresence-Publication-1 ";
  const tailOffset = Math.max(0,pdf.length-8192-marker.length);
  const tail = new TextDecoder("latin1").decode(pdf.subarray(tailOffset));
  const pos = tail.lastIndexOf(marker);
  check(pos >= 0,"The PDF differs from the certified edition. Use the exact finalized or signed publication PDF.");
  const body = pdf.subarray(0,tailOffset+pos);
  const xref = /startxref\s+([0-9]+)\s+%%EOF\s*$/.exec(new TextDecoder("latin1").decode(body.slice(-256)));
  check(xref,"The publication copy has an invalid PDF trailer.");
  const ending = "\nstartxref\n"+xref[1]+"\n%%EOF\n";
  check(tail.endsWith(ending),"The publication trailer has changed.");
  const encoded = tail.slice(pos+marker.length,-ending.length);
  check(/^[A-Za-z0-9+/]+={0,2}$/.test(encoded) && encoded.length % 4 === 0,"Invalid publication signature encoding.");
  const env = JSON.parse(decoder.decode(Uint8Array.from(atob(encoded),c=>c.charCodeAt(0))));
  const m = env.manifest;
  await signature(trust.public_key,env.signature,m);
  check(m.kind === "paper-presence-publication-v1" && m.registry === p.registry_id && m.allocation === p.allocation_id &&
    integer(m.original_length) && m.original_length > 0 && m.original_length < body.length &&
    m.certificate_sha256 === await hashObject(cert) && m.annotated_body_sha256 === await sha(body) &&
    p.pdf_sha256 === await sha(body.subarray(0,m.original_length)), "The publication copy does not match the certificate.");
  if (m.proof_url !== "certificate.json") {
    const url = new URL(m.proof_url);
    check(url.protocol === "https:" && !url.username && !url.password && /^[!-~]{1,1500}$/.test(m.proof_url) && !m.proof_url.includes("\\"),"Invalid signed publication link.");
  }
  return "Signed publication copy";
}
function markers(body,seen) {
  check(Array.isArray(body.nullifiers) && integer(body.credited_seconds) && body.credited_seconds === body.nullifiers.length,"The credited seconds disagree with the allocation.");
  for (const id of body.nullifiers) {
    check(typeof id === "string" && digestPattern.test(id) && !seen.has(id),"A time credit is invalid or appears twice.");
    seen.add(id);
  }
}
function liveness(body,isOwner) {
  const r = body.passive_liveness;
  if (body.camera_audit) {
    check(body.camera_audit.policy === compactV2 && r?.screened_seconds === body.credited_seconds,
      "This verifier requires the MiniFASNet V2 camera format and screening for every credited second. Earlier camera formats are unsupported.");
  }
  if (!r && isOwner) return;
  check(r?.policy_id === padPolicy.id && r.attestation === "registry-signed" && integer(r.screened_seconds) &&
    r.screened_seconds <= body.credited_seconds && same(Object.keys(r.windows).sort(),["inconclusive","passed","rejected"]) &&
    Object.values(r.windows).every(integer) && (!r.screened_seconds || r.windows.passed > 0),"Invalid registry-signed liveness coverage.");
  if (isOwner) {
    const parts = body.validator_policy.policies ?? [{policy:body.validator_policy,credited_seconds:body.credited_seconds}];
    const covered = parts.filter(x=>same(x.policy,padPolicy)).reduce((n,x)=>n+x.credited_seconds,0);
    check(covered === r.screened_seconds,"Liveness time differs from the signed policy allocation.");
  }
}
function field(value) { return value.toString(16).padStart(2,"0").padEnd(64,"0"); }
async function tag(parts) { return (await hashObject(parts)).slice(0,32).match(/../g).map(s => field(parseInt(s,16))); }
function estimate(runs, evidence) {
  const {prior,alpha,beta} = policy;
  const update = (p,r) => p*r/(1-p+p*r);
  const equilibrium = beta/(1-alpha+beta);
  let sum = 0;
  for (const [offset,length] of runs) {
    const forward = new Float64Array(length);
    let p = prior;
    for (let i=0;i<length;i++) {
      p = update(i ? equilibrium+(p-equilibrium)*(alpha-beta) : p,evidence.get(offset+i) ?? 1);
      forward[i] = p;
    }
    let backward = 1, subtotal = 0;
    for (let i=length-1;i>=0;i--) {
      subtotal += update(forward[i],backward);
      const factor = backward*(evidence.get(offset+i) ?? 1);
      backward = (alpha*factor+1-alpha)/(beta*factor+1-beta);
    }
    sum += subtotal;
  }
  const ms = sum*1000, floor = Math.floor(ms);
  return ms-floor === 0.5 ? floor+(floor%2) : Math.round(ms);
}
import {macModel,macPlan,appendMacInputs} from "./mac-activity.js?v=calendar-050";
const swellModel="swell-joint-pln-30s-5pct-editor-proxy-v1";
async function swellEvidence(body,e,submit,objects) {
  const modes=[];
  let end=0, starts=0, covered=0;
  const anchors=e.model===macModel ? macPlan(body) : null;
  if (anchors) {
    for (const [,duration,mode] of e.runs) {
      modes.push(mode);
      covered+=duration;
      if (mode===1) starts++;
    }
  } else for (const [pos,n,hard] of e.runs) {
    covered+=30*n;
    check(integer(pos) && integer(n) && n>0 && typeof hard==="boolean" && pos>=end &&
      pos+30*n<=body.credited_seconds,"Invalid SWELL coverage.");
    end=pos+30*n;
    modes.push(hard?1:2);
    if (hard) starts++;
    for(let i=1;i<n;i++) modes.push(0);
  }
  const ms=e.estimated_active_ms;
  check(e.modeled_seconds===covered && e.session_starts===starts &&
    (modes.length ? integer(ms) && ms<=1000*covered && (!anchors || ms%1000===0) : ms===null) &&
    e.proofs.length===Math.ceil(modes.length/16),"Invalid SWELL estimate or incomplete proofs.");
  const scope=[e.model,body.registry_id,body.work_id,body.allocation_id,body.pdf_sha256,
    isPrivateTime(body.scoped_time?.policy) ? body.scoped_time.order_commitment : await hashObject(body.nullifiers),e.runs,ms];
  // Hash the shared canonical bytes once, then append each chunk index.
  const {sha256}=await import("./engine.bundle.js");
  const prefix=sha256.create().update(text.encode(canonical(scope).slice(0,-1)+","));
  for(let j=0;j<e.proofs.length;j++) {
    const p=e.proofs[j],i=16*j,stop=Math.min(i+16,modes.length);
    check(!j || p.left===e.proofs[j-1].right,"Disconnected SWELL proof chunks.");
    const hashes=[hex(prefix.clone().update(text.encode(i+"]")).digest()),p.commitment,p.left,p.right];
    check(hashes.every(h=>typeof h==="string" && digestPattern.test(h)),"Invalid SWELL commitment.");
    const block=modes.slice(i,stop);
    while(block.length<16) block.push(3);
    const values=[...hashes.flatMap(h=>h.match(/../g).map(b=>parseInt(b,16))),
      ...block,Number(modes[stop]===0),Number(i===0),Number(stop===modes.length),stop===modes.length?ms:0];
    if (anchors) appendMacInputs(values,e.runs,anchors,i,stop);
    await submit(anchors?"macSwell":"swell",await proofText(p.proof,objects),values);
  }
  return {modeled:e.modeled_seconds,active:ms};
}
async function evidence(body, submit, objects) {
  const activity = body.sampled_activity;
  if (activity !== undefined) {
    check(activity.scheme === "ezkl-sampled-face-edit-v1" && Array.isArray(activity.samples),"Unknown sampled activity policy.");
    const ids = new Set();
    for (const s of activity.samples) {
      check(typeof s.id === "string" && !ids.has(s.id),"Invalid or repeated activity sample.");
      ids.add(s.id);
      if (s.outcome === "positive" || s.outcome === "negative") {
        const inputs = [s.commitment,field(Number(s.outcome === "positive")),...await tag([activity.scheme,body.registry_id,body.work_id,s.id])];
        await submit("activity",s.proof,inputs);
      } else check(["interrupted","missed","proof_failed"].includes(s.outcome),"Unrecognized activity sample outcome.");
    }
  }
  const e = body.engagement;
  if (e === undefined) return {modeled:0,active:null};
  if (e.model===swellModel || e.model===macModel) return swellEvidence(body,e,submit,objects);
  check(e.model === model && e.calibration === policy.calibration && Array.isArray(e.runs) && Array.isArray(e.classes) &&
    Array.isArray(e.positions) && Array.isArray(e.proofs) && e.positions.length === e.classes.length &&
    e.proofs.length === Math.ceil(e.classes.length/32),"Unrecognized or incomplete engagement model.");
  let end = 0, covered = 0, run = 0;
  for (const [offset,length] of e.runs) {
    check(integer(offset) && integer(length) && length > 0 && offset >= end && offset+length <= body.credited_seconds,"Invalid engagement coverage.");
    end = offset+length;
    covered += length;
  }
  const observed = new Map();
  for (const [i,position] of e.positions.entries()) {
    while (run < e.runs.length && position >= e.runs[run][0]+e.runs[run][1]) run++;
    check(integer(position) && run < e.runs.length && position >= e.runs[run][0]+4 &&
      (!i || position-e.positions[i-1]>=5) && integer(e.classes[i]) && e.classes[i]<policy.likelihood_ratios.length,"Invalid engagement observation window.");
    observed.set(position,policy.likelihood_ratios[e.classes[i]]);
  }
  const active = covered ? estimate(e.runs,observed) : null;
  check(e.modeled_seconds === covered && e.estimated_active_ms === active,"The reported engagement time differs from the recomputed estimate.");
  const scope = [model,body.registry_id,body.work_id,body.allocation_id,body.pdf_sha256,
    isPrivateTime(body.scoped_time?.policy) ? body.scoped_time.order_commitment : await hashObject(body.nullifiers),e.runs,e.positions];
  for (const [i,item] of e.proofs.entries()) {
    const chunk = e.classes.slice(i*32,(i+1)*32);
    while (chunk.length < 32) chunk.push(policy.classes[0]);
    await submit("engagement",item.proof,[item.commitment,...chunk.map(c=>field(c+1)),...await tag([...scope,i*32])]);
  }
  return {modeled:covered,active};
}
export async function verify(pdf,cert,trust,progress,histories=[],audit=null,objects=null,historyObjects=null) {
  const p = cert?.payload;
  check(p?.kind === "attendance-allocation-v1" && p.proof_type === "ed25519-registry-receipt" && p.zero_knowledge === false,"Unsupported certificate format. Choose a Proof of Human Work allocation certificate.");
  check(typeof trust?.registry_id === "string" && trust.registry_id === p.registry_id,"The signed registry ID does not match the expected issuer. Check the public key and certificate.");
  await signature(trust.public_key,cert.signature,p);
  const edition = pdf === null ? null : await matchPDF(pdf,cert,trust);
  const allSeconds = new Set(), allocations = new Set(), cameraSlots = new Map();
  let current = cert, latest, total = 0, revisions = 0, audited = true;
  const links = [], credentials = new Map();
  let scopedSeconds = 0, privateSeconds = 0;
  while (current) {
    const body = current.payload;
    check(typeof body.pdf_sha256 === "string" && digestPattern.test(body.pdf_sha256),"Invalid certified PDF digest.");
    check(body.registry_id === trust.registry_id && body.kind === p.kind && body.proof_type === p.proof_type &&
      body.zero_knowledge === false && !allocations.has(body.allocation_id), "Invalid or repeated allocation in revision history.");
    allocations.add(body.allocation_id);
    if (current !== cert) await signature(trust.public_key,current.signature,body);
    check(!body.abstract_proofs?.length,"This reader does not support legacy abstract-judge proofs.");
    if (Object.hasOwn(body,"manuscript_binding")) {
      const b = body.manuscript_binding;
      check(b?.policy==="pohw-latex-entry-and-digest-v2" && Object.keys(b).length===3 &&
        body.build_profile==="pdflatex-v1" && body.judge_source?.policy==="consolidated-latex-utf8-sha256-v1" &&
        [b.entry_commitment,b.source_commitment,body.source_commitment,body.source_archive_sha256,
          body.pdf_sha256,body.judge_source.commitment].every(x=>typeof x==="string" && digestPattern.test(x)),
          "Malformed signed manuscript binding.");
    }
    const chain = body.continuity;
    check(!("continuity" in body) || (chain && typeof chain === "object" && !Array.isArray(chain)), "Malformed continuity evidence.");
    check(!body.history?.length || chain, "Missing continuity evidence for the claimed history.");
    let allocation = body;
    if (chain) {
      progress("Checking signed revision history…");
      const {verifyLink} = await import("./continuity/check.js?v=camera-069");
      links.push(await verifyLink(body,trust,signature,progress));
      if (chain.base_certificate) {
        allocation = chain.base_certificate.payload;
        if (current === cert) check(integer(chain.original_length) && chain.original_length > 0 &&
          (pdf === null || (chain.original_length <= pdf.length && await sha(pdf.subarray(0,chain.original_length)) === allocation.pdf_sha256)),
          "Linked PDF differs from its certified original.");
      }
    }
    const verified = await verifyAllocation(allocation,trust,progress,current===cert ? histories : [],cameraSlots,allSeconds,credentials,objects,historyObjects);
    if (audit) {
      const original=chain?.base_certificate??current;
      const allocationHash=await hashObject([trust.public_key,original.payload]);
      const parts=[allocation,...(allocation.team?.contributions??[]).map(env=>env.body)];
      for (const part of parts) {
        const issuer=part===allocation?trust.public_key:part.issuer.public_key;
        const id=part.scoped_time?.credential;
        if (part.credited_seconds && !id) audit.missingCredential=true;
        if (audit.strict && part.credited_seconds && (!id || trust.scoped_credentials?.[issuer]!==id))
          throw Error("Every contributing credential needs an independently pinned scoped-time proof.");
        if (id && audit.credentials.has(issuer) && audit.credentials.get(issuer)!==id)
          throw Error("Recording credential changed under the same signing key.");
        if (id && part.credited_seconds) audit.credentials.set(issuer,id);
        for(const marker of part.nullifiers) {
          const previous=audit.owners.get(marker);
          if(previous && previous!==allocationHash)
            throw Error("Double allocation. Marker "+marker+" is in distinct signed allocations "+previous+" and "+allocationHash+".");
          audit.owners.set(marker,allocationHash);
        }
      }
    }
    for (const part of [allocation,...(allocation.team?.contributions ?? []).map(e => e.body)]) {
      if (isCalendar(part) || isPrivateTime(part.scoped_time?.policy)) privateSeconds += part.credited_seconds;
    }
    scopedSeconds += verified.scoped;
    latest ??= verified;
    audited &&= verified.cameraRequirementMet;
    revisions++;
    total += verified.recorded;
    current = chain?.parent;
  }
  check(audited,"Camera audit requirement unmet: every contributing device in every credited edition needs verified camera evidence.");
  return {...latest,scopedSeconds,privateSeconds,edition,hash:p.pdf_sha256,cameraRequirementMet:audited,history:{revisions,total,links}};
}
export function checkCameraMinutes(part, editionRequirement) {
  if (isCalendar(part)) {
    check(editionRequirement===isolatedCameraRequirement, "Private camera evidence requires minute isolation.");
    return;
  }
  const batches = part.scoped_time?.checkpoints, runs = part.camera_audit?.runs;
  const isolated = part.camera_audit?.scope === isolatedCameraScope;
  if (editionRequirement === isolatedCameraRequirement && part.credited_seconds > 0)
    check(isolated, "Every credited device must use this edition's minute-isolation policy.");
  if (isolated && part.credited_seconds > 0) {
    check(Array.isArray(batches) && batches.length, "Minute-isolation requires verifiable time checkpoints for each credited minute.");
  }
  if (!batches || !runs) return;
  if (Object.hasOwn(part.camera_audit,"sampling")) {
    const counts = new Map();
    for (const {minute,count} of batches) counts.set(minute,(counts.get(minute) ?? 0)+count);
    check(same(part.camera_audit.sampling.credits,[...counts].sort((a,b)=>a[0]-b[0])),
      "Camera draw differs from timestamped time allocations.");
  }
  const excluded = isolated ? new Set(part.camera_audit.excluded.map(item => item.minute)) : new Set();
  let index = 0, prior, remaining;
  for (const {minute,count} of batches) {
    check(!excluded.has(minute), "An excluded camera minute cannot contribute any seconds.");
    if (prior !== minute) {
      const start = minute * 60;
      while (index < runs.length && Math.floor(runs[index][1]/1000) <= start) index++;
      remaining = 0;
      for (let j = index; j < runs.length && runs[j][0] < (start + 60)*1000; j++) {
        const [lo,hi] = runs[j];
        remaining += Math.max(0,Math.min(Math.floor(hi/1000),start+60)-Math.max(Math.ceil(lo/1000),start));
      }
      prior = minute;
    }
    remaining -= count;
    check(remaining >= 0,"Timestamped seconds fall outside the disclosed camera recording intervals.");
  }
}
async function verifyAllocation(p,trust,progress,histories,cameraSlots,allSeconds,credentials,objects,historyObjects) {
  const sourceFor = part => isCalendar(part) || part.camera_audit?.scope === isolatedCameraScope ? objects : undefined;
  if (p.visible_abstract) check(p.visible_abstract.policy === "poppler-cropbox-2000-tesseract-eng-page1-v1","Unknown visible abstract policy.");
  const seen = new Set();
  markers(p,seen);
  const {checkScopedTime} = await import("./scoped-time.js?v=camera-069");
  const sampledTime = p.scoped_time?.policy===sampledTimePolicy ? p.scoped_time.audit.openings.length : null;
  let scoped = await checkScopedTime(p,trust.public_key,trust.scoped_credentials,credentials,sourceFor(p),cameraSlots);
  check(seen.size || p.team,"The certificate has no time allocation.");
  check(!histories.length || p.camera_audit,"No primary camera history to compare.");
  if ("camera_requirement" in p) {
    check(["per-device-complete-minute-v1",isolatedCameraRequirement].includes(p.camera_requirement),"Unknown camera audit requirement.");
  }
  if (p.credited_seconds > 0) {
    check((p.camera_requirement === isolatedCameraRequirement) === (isCalendar(p) || p.camera_audit?.scope === isolatedCameraScope),
      "Camera audit scope differs from this edition's declared policy.");
  }
  const counts = {activity:0,engagement:0,camera:0};
  async function countCameraCoverage(part) {
    const report=part.camera_audit;
    if (isCalendar(part)) {
      const rows=part.scoped_time.checkpoints;
      counts.excludedCameraMinutes=(counts.excludedCameraMinutes??0)+rows.filter(r=>r.kind>=2).length;
      if ([pairedPolicy,fullPolicy].includes(part.scoped_time.policy)) {
        if (part.scoped_time.policy===fullPolicy) counts.fullDevices=(counts.fullDevices??0)+1;
        const metrics=coverage(part);
        counts.pairedDevices=(counts.pairedDevices??0)+1;
        counts.pairedPuzzles=(counts.pairedPuzzles??0)+Number(part.scoped_time.audit.puzzle!==null);
        counts.pairedSeconds=(counts.pairedSeconds??0)+part.credited_seconds;
        counts.pairedDraws=(counts.pairedDraws??0)+metrics.timeDraws;
        counts.pairedDirect=(counts.pairedDirect??0)+metrics.direct;
        counts.uncheckedCamera=(counts.uncheckedCamera??0)+report.slots.length-metrics.windows;
        if (metrics.cameraDraws) {
          counts.cameraSampledPopulation=(counts.cameraSampledPopulation??0)+metrics.eligible;
          counts.cameraDrawn=(counts.cameraDrawn??0)+metrics.cameraDraws;
        }
      } else if (report.sampling) {
        const {sampleSize}=await import("./sampled-time.js");
        const n=rows.filter(r=>r.kind===1 && r.count).length;
        counts.cameraSampledPopulation=(counts.cameraSampledPopulation??0)+n;
        counts.cameraDrawn=(counts.cameraDrawn??0)+sampleSize(n);
      } else {
        counts.uncreditedCameraWindowsSkipped=(counts.uncreditedCameraWindowsSkipped??0)+report.slots.filter(s=>!Object.hasOwn(s,"proof")).length;
      }
      return;
    }
    if (Object.hasOwn(report,"proof_scope")) {
      const skipped = report.slots.filter(slot=>!Object.hasOwn(slot,"proof")).length;
      counts.uncreditedCameraWindowsSkipped = (counts.uncreditedCameraWindowsSkipped ?? 0) + skipped;
    }
    if (!Object.hasOwn(report,"sampling")) return;
    const {sampledCameraPopulation} = await import("./camera.js?v=camera-069");
    const {sampleSize} = await import("./sampled-time.js");
    const n = sampledCameraPopulation(report);
    counts.cameraSampledPopulation = (counts.cameraSampledPopulation ?? 0) + n;
    counts.cameraDrawn = (counts.cameraDrawn ?? 0) + sampleSize(n);
  }
  if (p.camera_audit !== undefined) {
    const {verifyCamera} = await import("./camera.js?v=camera-069");
    const known = cameraSlots;
    counts.cameraPolicy = p.camera_audit.policy;
    counts.cameraCheckpoints = p.camera_audit.slots.length;
    counts.excludedCameraMinutes = p.camera_audit.scope === isolatedCameraScope ? p.camera_audit.excluded.length : 0;
    counts.camera = isCalendar(p) ? p.camera_audit.slots.filter(s=>Object.hasOwn(s,"proof")).length : await verifyCamera(p.camera_audit,p.work_id,trust.public_key,signature,known,
      p.credited_seconds,sourceFor(p),p.scoped_time?.checkpoints);
    await countCameraCoverage(p);
    for (const other of histories) {
      check(other?.payload?.registry_id === trust.registry_id,"Camera comparison uses a different registry.");
      await signature(trust.public_key,other.signature,other.payload);
      checkCameraMinutes(other.payload,other.payload.camera_requirement);
      if (isCalendar(other.payload)) {
        const original=other.payload.continuity?.base_certificate?.payload ?? other.payload;
        for (const k of ["registry_id","allocation_id","work_id","camera_audit","scoped_time","nullifiers","engagement","credited_seconds"])
          check(same(other.payload[k],original[k]),"The linked publication changed its private recording.");
        await verifyCalendar(original,trust.public_key,historyObjects instanceof Map ? historyObjects.get(other) : historyObjects,known);
        continue;
      }
      await verifyCamera(other.payload.camera_audit,other.payload.work_id,trust.public_key,signature,known,
        other.payload.credited_seconds,historyObjects instanceof Map ? historyObjects.get(other) : historyObjects,other.payload.scoped_time?.checkpoints);
    }
  }
  async function submit(kind,proof,expected) {
    if (kind==="macSwell") {
      progress("Checking private activity against recording commitments…");
      const {checkMacSwellProof}=await import("./continuity/honk.js?v=calendar-050");
      await checkMacSwellProof(proof,expected);
      counts.mac=(counts.mac || 0)+1;
      counts.engagement++;
      return;
    }
    if (kind==="swell") {
      progress("Checking private SWELL activity proof…");
      const {checkSwellProof}=await import("./continuity/honk.js?v=calendar-050");
      await checkSwellProof(proof,expected); counts.engagement++; return;
    }
    progress("Checking "+kind+" proof "+(counts[kind]+1)+"…");
    const {checkProof} = await import("./engine.bundle.js");
    await checkProof(kind,proof,expected);
    counts[kind]++;
  }
  liveness(p,true);
  let {modeled,active} = await evidence(p,submit,sourceFor(p));
  let devices = Number(seen.size > 0);
  let auditedDevices = Number(p.credited_seconds > 0 && counts.camera > 0);
  if (p.team) {
    const t = p.team, m = t.paper.body;
    check(m.kind === "shared-paper-v1" && m.id === p.work_id && same(m.issuer,{registry_id:trust.registry_id,public_key:trust.public_key}) && typeof m.title === "string" &&
      m.title.length > 0 && m.title.length <= 160 && typeof m.entry === "string" && !m.entry.startsWith("/") && !m.entry.includes("\\") &&
      !m.entry.split("/").includes("..") && /\.(tex|md|txt)$/i.test(m.entry),"The signed team manifest does not match this paper.");
    await signature(trust.public_key,t.paper.signature,m);
    const manifestHash = await hashObject(t.paper);
    const keys = new Set([trust.public_key]), registries = new Set([trust.registry_id]);
    for (const env of t.contributions) {
      const b = env.body, issuer = b.issuer;
      check(b.kind === "paper-contribution-v1" && b.paper === manifestHash && b.work_id === p.work_id && b.state === "ready" &&
        integer(b.sequence) && b.sequence > 0 && !keys.has(issuer.public_key) && /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(issuer.registry_id) &&
        !registries.has(issuer.registry_id) && b.engagement && b.sampled_activity,"Invalid or repeated team contribution.");
      await signature(issuer.public_key,env.signature,b);
      keys.add(issuer.public_key); registries.add(issuer.registry_id);
      if ("camera_audit" in b) {
        const {verifyCamera} = await import("./camera.js?v=camera-069");
        const windows = isCalendar(b) ? b.camera_audit.slots.filter(s=>Object.hasOwn(s,"proof")).length : await verifyCamera(b.camera_audit,b.work_id,issuer.public_key,signature,cameraSlots,
          b.credited_seconds,sourceFor(b),b.scoped_time?.checkpoints);
        counts.camera += windows;
        counts.cameraCheckpoints = (counts.cameraCheckpoints ?? 0) + b.camera_audit.slots.length;
        await countCameraCoverage(b);
        if (b.camera_audit.scope === isolatedCameraScope) counts.excludedCameraMinutes = (counts.excludedCameraMinutes ?? 0) + b.camera_audit.excluded.length;
        counts.cameraPolicy ??= b.camera_audit.policy;
        auditedDevices += Number(b.credited_seconds > 0 && windows > 0);
      }
      markers(b,seen); scoped += await checkScopedTime(b,issuer.public_key,trust.scoped_credentials,credentials,sourceFor(b),cameraSlots); liveness(b,false);
      const e = await evidence({...b,registry_id:issuer.registry_id,allocation_id:"team-contribution-v1",pdf_sha256:b.paper},submit,sourceFor(b));
      modeled += e.modeled;
      active = modeled ? (active ?? 0)+(e.active ?? 0) : null;
      devices += Number(b.credited_seconds > 0);
    }
    check(same(t.totals,{recorded_seconds:seen.size,modeled_seconds:modeled,estimated_active_ms:active,contributor_devices:devices}),"Team totals disagree with the signed contributions.");
  }
  for (const part of [p,...(p.team?.contributions ?? []).map(e=>e.body)]) checkCameraMinutes(part,p.camera_requirement);
  const cameraRequirementMet = auditedDevices > 0 && auditedDevices === devices;
  for (const marker of seen) {
    check(!allSeconds.has(marker),"A credited second appears in multiple editions.");
    allSeconds.add(marker);
  }
  return {sampledTime,scoped,recorded:seen.size,modeled,active,devices,auditedDevices,cameraRequirementMet,counts,hash:p.pdf_sha256,registry:p.registry_id,team:Boolean(p.team)};
}
