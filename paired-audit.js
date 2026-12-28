// Reconstruct the policy-specific populations from ordered, verified rows. No positions,
// probability parameters or verification keys are chosen by the certificate.
import {samplePositions,sampleSize,checkedSeed} from "./sampled-time.js";

export const pairedPolicy="private-calendar-paired-mac-v2";
export const fullPolicy="private-calendar-full-mac-v3";
export const ledgerMethod="noir-private-ledger-v1";
const pairedDomain="PoHW/calendar/paired-150m-1pct-95/v2";
const fullDomain="PoHW/calendar/full-150m-1pct-95/v3";
const encoder=new TextEncoder();
const sha=async bytes=>new Uint8Array(await crypto.subtle.digest("SHA-256",bytes));
const hex=bytes=>Array.from(bytes,b=>b.toString(16).padStart(2,"0")).join("");
const valid=value=>{if(!value) throw Error("Invalid combined camera and time audit.");};
const hash=s=>valid(typeof s==="string" && /^[0-9a-f]{64}$/.test(s));
const count=n=>n?sampleSize(n):0;
function savings(n,units) {return units-count(n)>=5;}
async function draw(n,seed,label,domain) {
  const prefix=encoder.encode(domain+"/"+label+"\0");
  const stream=await sha(Uint8Array.from([...prefix,...seed]));
  return samplePositions(n,stream,count(n));
}

export function coverage(p) {
  const s=p.scoped_time, rows=s.checkpoints;
  let eligible=0,credited=0,direct=0,windows=0;
  for(const [i,r] of rows.entries()) {
    if (r.kind===1 && r.count) eligible++;
    if (r.count) credited++;
    if (s.chunks[i].method!==ledgerMethod) {
      direct+=r.count;
      if (r.kind===1) windows++;
    }
  }
  return {eligible,direct,windows,cameraDraws:savings(eligible,eligible)?count(eligible):0,
    timeDraws:s.policy===pairedPolicy && savings(p.credited_seconds,credited)?count(p.credited_seconds):0};
}

export async function pairedPlan(p,issuer,context) {
  const s=p.scoped_time, rows=s.checkpoints, audit=s.audit;
  valid([pairedPolicy,fullPolicy].includes(s.policy));
  const exhaustive=s.policy===fullPolicy,domain=exhaustive?fullDomain:pairedDomain;
  valid(audit && Object.keys(audit).sort().join(",")==="claim,puzzle,receipts" &&
    Array.isArray(audit.receipts) && audit.receipts.length===rows.length && s.chunks.length===rows.length);
  const receiptDigest=s=>{
    if (!(exhaustive && typeof s==="string" && /^[0-9a-f]{128}$/.test(s))) hash(s);
  };
  const ordered=[],pool=[],credited=[],starts=[];
  let total=0;
  for (const [i,r] of rows.entries()) {
    const {kind,full,count:n,camera,activity}=r, end=s.chunks[i].end, stamps=audit.receipts[i];
    hash(end);
    valid(Number.isInteger(n) && n>=0 && n<=60 && Number.isInteger(kind) && kind>=0 && kind<=3 &&
          typeof full==="boolean" && (kind<2 || !n));
    if (stamps!==null) {
      valid(Array.isArray(stamps) && stamps.length===2 && Array.isArray(stamps[1]) && stamps[1].length<=n);
      if (kind===1) receiptDigest(stamps[0]); else valid(stamps[0]===null);
      let size=0;
      for (const b of stamps[1]) {
        valid(Array.isArray(b) && b.length===2 && Number.isInteger(b[0]) && b[0]>0 && b[0]<=60);
        receiptDigest(b[1]); size+=b[0];
      }
      valid(size===n);
    }
    if (n) {
      if (kind===1) pool.push(i);
      credited.push(i); starts.push(total); total+=n;
    }
    ordered.push([kind,full,n,camera,activity,end,stamps]);
  }
  const anchor=rows.findIndex(r=>r.kind===1 && r.full);
  valid(anchor>=0 && total>0 && total===p.credited_seconds && total===p.nullifiers.length);
  const challenge=await sha(encoder.encode(JSON.stringify([domain,hex(context),issuer,p.work_id,s.credential,
    pool.length,total,ordered,p.nullifiers])));
  valid(hex(challenge)===audit.claim);
  const cameras=savings(pool.length,pool.length),times=!exhaustive && savings(total,credited.length);
  valid((audit.puzzle!==null)===(cameras||times));
  const seed=audit.puzzle===null?null:await checkedSeed(challenge,audit.puzzle);
  const selected=new Set(cameras?(await draw(pool.length,seed,"camera",domain)).map(i=>pool[i]):pool);
  if (![...selected].some(i=>rows[i].full)) selected.add(anchor);
  const positions=times?await draw(total,seed,"time",domain):null;
  if (exhaustive) return {selected,required:new Set(rows.keys()),positions:null,challenge,anchor,
    prepared:await sha(encoder.encode("PoHW/calendar/prepared-full/v3"))};
  const required=new Set(selected);
  if (positions===null) for (const i of credited) required.add(i);
  else {
    let cursor=0;
    for (const pos of positions) {
      while (cursor+1<starts.length && starts[cursor+1]<=pos) cursor++;
      required.add(credited[cursor]);
    }
  }
  return {selected,required,positions,challenge,prepared:await sha(encoder.encode("PoHW/calendar/prepared-row/v2"))};
}
