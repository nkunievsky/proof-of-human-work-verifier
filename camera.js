import {proofText} from "./proof-objects.js";
import {canonical} from "./verify.js?v=camera-040";

import {verifyMapReceipt, cameraModule, mapPolicy, compactPolicy} from "./map-receipt.mjs";
const verifiers = new Map();
const policy = "camera-minute-3-experimental-v1";
const text = new TextEncoder();
const hex = bytes => Array.from(new Uint8Array(bytes),x=>x.toString(16).padStart(2,"0")).join("");
const raw = h => Uint8Array.from(h.match(/../g),x=>parseInt(x,16));
const sha = async b => hex(await crypto.subtle.digest("SHA-256",b));
const hash = obj => sha(text.encode(canonical(obj)));
const hashPattern = /^[0-9a-f]{64}$/;

export const isolatedCameraScope = "disclosed-minute-isolation-v2";
export const isolatedCameraRequirement = "per-device-supported-minute-v2";
const exclusionReasons = new Set(["missing", "screen", "timestamp", "interrupted", "face", "time", "evidence"]);

function fail() { throw Error("Invalid or incomplete timestamped camera sequence."); }

function cameraSchedule(report, isolated) {
  const items = new Map();
  const excluded = new Set();
  for (const group of isolated ? [report.slots, report.excluded] : [report.slots]) {
    if (!Array.isArray(group)) fail();
    let prior = -1;
    for (const item of group) {
      const gap = isolated && group === report.excluded;
      const minute = gap ? item?.minute : item?.entry?.body?.minute;
      if (!Number.isSafeInteger(minute) || minute <= prior || minute > 100000000 || items.has(minute)) fail();
      if (gap) {
        const hasEntry = Object.hasOwn(item,"entry");
        if (!exclusionReasons.has(item.reason) || (item.reason === "missing" && hasEntry) ||
            (!hasEntry && ["screen","timestamp","face","evidence"].includes(item.reason)) ||
            Object.keys(item).some(k => !["minute","reason","entry"].includes(k)) ||
            (Object.hasOwn(item, "entry") && item.entry?.body?.minute !== minute)) fail();
        excluded.add(minute);
      }
      prior = minute;
      items.set(minute,item);
    }
  }
  const touched = new Set(), complete = new Set(), endpoints = new Set();
  let priorEnd = 0, availableSeconds = 0, priorMinute = -1;
  for (const pair of report.runs) {
    if (!Array.isArray(pair) || pair.length !== 2) fail();
    const [start,end] = pair;
    if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || start < priorEnd || start > end) fail();
    priorEnd = end;
    const first = Math.floor(start/60000), last = Math.ceil(end/60000)-1;
    if (last-first > items.size+1) fail();
    endpoints.add(Math.floor(end/60000));
    for (let minute = first; start < end && minute <= last; minute++) {
      const lo = Math.max(start,minute*60000), hi = Math.min(end,(minute+1)*60000);
      touched.add(minute);
      const full = hi-lo === 60000;
      if (full || (isolated && minute === priorMinute)) {
        if (!items.has(minute)) fail();
        if (full) {
          complete.add(minute);
          if (!isolated && complete.size > 1440) fail();
        }
      }
      if (!excluded.has(minute)) availableSeconds += Math.max(0,Math.floor(hi/1000)-Math.ceil(lo/1000));
      priorMinute = minute;
    }
  }
  if (![...complete].some(m => !excluded.has(m))) fail();
  for (const [minute,item] of items) {
    if (isolated ? !touched.has(minute) && !(item.reason === "interrupted" && endpoints.has(minute)) : !complete.has(minute)) fail();
  }
  return {ordered:[...items].sort((a,b)=>a[0]-b[0]),excluded,availableSeconds,complete};
}

export function sampledCameraPopulation(report) {
  const windows = new Set(report.slots.map(item=>item.entry.body.minute));
  return report.sampling.credits.filter(([minute])=>windows.has(minute)).length;
}

const drawPolicy = "pp-camera-minute-draw-chiavdf-150m-1pct-95-v1";

function withAnchor(chosen,slots,complete) {
  if (![...chosen].some(m=>complete.has(m))) {
    const anchor = slots.find(m=>complete.has(m));
    if (anchor === undefined) fail();
    chosen.add(anchor);
  }
  return chosen;
}

export async function requiredCameraMinutes(report,work,credential,ordered,complete,checkpoints) {
  if (report.scope !== isolatedCameraScope) fail();
  const slots = report.slots.map(s => s.entry.body.minute);
  if (Object.hasOwn(report,"proof_scope")) {
    if (report.proof_scope !== "credited-camera-windows-v1" || Object.hasOwn(report,"sampling") ||
        !Array.isArray(checkpoints) || !checkpoints.length) fail();
    // Derive the required proofs from this device's time ledger, including split batches.
    const credited = new Set(checkpoints.map(b=>b.minute));
    const chosen = new Set(slots.filter(m=>credited.has(m)));
    const {sampleSize} = await import("./sampled-time.js");
    if (chosen.size && chosen.size-sampleSize(chosen.size) >= 5) fail();
    return withAnchor(chosen,slots,complete);
  }
  const draw = report.sampling;
  if (!draw || Object.keys(draw).sort().join() !== "credits,policy,puzzle" ||
      draw.policy !== drawPolicy || !Array.isArray(draw.credits) || !draw.credits.length) fail();
  const supported = new Set(slots), pool = [];
  let prior = -1;
  for (const pair of draw.credits) {
    if (!Array.isArray(pair) || pair.length !== 2) fail();
    const [m,count] = pair;
    if (!Number.isSafeInteger(m) || m <= prior || !Number.isSafeInteger(count) || count < 1 || count > 60) fail();
    prior = m;
    if (supported.has(m)) pool.push(m);
  }
  const {sampleSize,samplePositions,checkedSeed} = await import("./sampled-time.js");
  const n = pool.length, size = sampleSize(n);
  if (n-size < 5) fail();
  const tip = ordered.findLast(([,item])=> item.entry)?.[1].entry.body;
  const lastStamp = await sha(Uint8Array.from(atob(report.slots.at(-1).response),c=>c.charCodeAt(0)));
  const challenge = await hash([drawPolicy,work,credential,report.policy,report.scope,report.runs,tip,lastStamp,
    slots,report.excluded.map(g=>[g.minute,g.reason]),draw.credits]);
  const positions = await samplePositions(n,await checkedSeed(raw(challenge),draw.puzzle),size);
  return withAnchor(new Set(positions.map(i=>pool[i])),slots,complete);
}

export async function verifyCamera(report,work,credential,signature,known,creditedSeconds,objects,checkpoints) {
  const isolated = report?.scope === isolatedCameraScope;
  if ((!isolated && report?.scope !== "disclosed-history-only") ||
      (isolated ? ![mapPolicy,compactPolicy].includes(report.policy) : ![policy,mapPolicy].includes(report.policy)) ||
      !Array.isArray(report.runs) || !Array.isArray(report.slots) || !report.slots.length ||
      (!isolated && report.slots.length > 1440) || !hashPattern.test(credential)) fail();
  const {ordered,excluded,availableSeconds,complete} = cameraSchedule(report,isolated);
  const chosen = Object.hasOwn(report,"sampling") || Object.hasOwn(report,"proof_scope")
    ? await requiredCameraMinutes(report,work,credential,ordered,complete,checkpoints) : null;
  const {cameraTimestamp,cameraProof} = await import("./engine.bundle.js");
  const seed = await sha(raw(credential));
  const key = await crypto.subtle.importKey("raw",raw(seed),{name:"HMAC",hash:"SHA-256"},false,["sign"]);
  let previous = "00".repeat(32), runIndex = 0;
  for (const [minute,item] of ordered) {
    if (excluded.has(minute) && !Object.hasOwn(item,"entry")) continue;
    const b = item.entry?.body;
    const enrollment = await hash([policy,{work,credential,first_minute:minute,minutes:1,seed}]);
    const dual = b && Object.hasOwn(b,"timestamp_policy");
    const authority = Object.hasOwn(item,"authority") ? item.authority : "freetsa";
    if ((dual && b.timestamp_policy !== "camera-rfc3161-freetsa-opentsa-v1") ||
        !(dual ? ["freetsa","opentsa"].includes(authority) : authority === "freetsa")) fail();
    if (!b || b.enrollment !== enrollment || b.policy !== report.policy || b.minute !== minute ||
        b.previous !== previous || !hashPattern.test(b.commitment) || !hashPattern.test(b.jpeg_commitment) ||
        Object.keys(b).sort().join() !== "commitment,enrollment,jpeg_commitment,minute,policy,previous,times_ms" + (dual ? ",timestamp_policy" : "")) fail();
    const msg = text.encode(canonical([policy,credential,minute]));
    let offset;
    for (let c=0;c<256 && offset===undefined;c++) {
      const draw = new Uint8Array(await crypto.subtle.sign("HMAC",key,new Uint8Array([...msg,c])));
      const n = draw.find(v=>v<250);
      if (n!==undefined) offset = (n%50)*1000;
    }
    const t=b.times_ms;
    if (offset===undefined || !Array.isArray(t) || t.length!==3 || !t.every(Number.isSafeInteger) ||
        t[0]<offset || t[0]>offset+2000 ||
        !t.slice(1).every((v,i)=>v-t[i]>=650 && v-t[i]<=2500)) fail();
    if (isolated) {
      const first = minute*60000 + t[0], last = minute*60000 + t[2];
      while (runIndex < report.runs.length && report.runs[runIndex][1] < last) runIndex++;
      const run = report.runs[runIndex];
      if (!run || run[0] > first) fail();
    }
    await signature(credential,item.entry.signature,b);
    previous = await hash(b);
    const id = credential + "/" + minute;
    if (known.has(id) && known.get(id)!==previous) throw Error("Conflicting camera histories for the same minute.");
    known.set(id,previous);
    if (excluded.has(minute)) continue;
    const issued = await cameraTimestamp(text.encode(canonical(item.entry)),item,authority);
    if (!(issued >= minute*60000+Math.floor(t[2]/1000)*1000 && issued <= minute*60000+75000)) fail();
    if (chosen && !chosen.has(minute)) {
      if (Object.hasOwn(item,"proof")) fail();
      continue;
    }
    if (!Object.hasOwn(item,"proof")) fail();
    const {commitment,...header}=b;
    if (report.policy === mapPolicy || report.policy === compactPolicy) {
      const proof = await proofText(item.proof, isolated ? objects : undefined);
      if (proof.length > 4*Math.ceil(4*1024*1024/3)) fail();
      const file = cameraModule(report.policy);
      if (!verifiers.has(file)) {
        const response = await fetch(new URL("./circuits/" + file, import.meta.url));
        if (!response.ok) throw Error("Could not load " + file);
        verifiers.set(file, await WebAssembly.compile(await response.arrayBuffer()));
      }
      const verifier = verifiers.get(file);
      verifyMapReceipt(verifier,raw(commitment),Uint8Array.from(atob(proof), c=>c.charCodeAt(0)));
    } else await cameraProof(item.proof,raw(await hash(header)+commitment));
  }
  if (!Number.isSafeInteger(creditedSeconds) || creditedSeconds < 0 || creditedSeconds > availableSeconds)
    throw Error("The registry's credited duration is inconsistent with its disclosed camera recording intervals.");
  return chosen?.size ?? report.slots.length;
}
