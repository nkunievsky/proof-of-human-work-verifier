// The proof binds the private dated receipts to this ordered, undated projection.
// Load only verifier modules distributed with the reader.
import {proofText} from "./proof-objects.js";
import {compactV2,cameraModule,verifyMapReceipt} from "./map-receipt.mjs?v=camera-069";
import {macModel} from "./mac-activity.js?v=calendar-050";
import {pairedPolicy,fullPolicy,ledgerMethod,pairedPlan} from "./paired-audit.js?v=calendar-050";
export const calendarPolicy = "private-calendar-mac-v1";
export const calendarScope = "calendar-private-isolation-v1";
const zero = new Uint8Array(32), encoder = new TextEncoder(), modules = new Map();
const digest = async bytes => new Uint8Array(await crypto.subtle.digest("SHA-256",bytes));
const encode = s => encoder.encode(s);
const check = valid => { if (!valid) throw Error("Invalid private recording or calendar evidence."); };
const exact = (o,names) => check(o && typeof o==="object" && !Array.isArray(o) &&
  Object.keys(o).sort().join(" ")===names && Object.keys(o).every(k=>!k.includes(" ")));
const integer = (n,max) => Number.isSafeInteger(n) && n>=0 && n<=max;
const word = n => Uint8Array.of(n>>>24,n>>>16,n>>>8,n);
function raw(s) {
  check(typeof s==="string" && /^[0-9a-f]{64}$/.test(s));
  return Uint8Array.from(s.match(/../g),b=>parseInt(b,16));
}
function pack(parts) {
  const result=new Uint8Array(parts.reduce((n,p)=>n+p.length,0));
  let pos=0;
  for (const p of parts) { result.set(p,pos); pos+=p.length; }
  return result;
}
export function isCalendar(p) {
  const hidden=[calendarPolicy,pairedPolicy,fullPolicy].includes(p.scoped_time?.policy);
  check(hidden===(p.camera_audit?.scope===calendarScope));
  return hidden;
}
async function receipt(file,root,descriptor,objects,calendar) {
  const text=await proofText(descriptor,objects);
  check(calendar ? text.length===524288 : text.length<=4*Math.ceil(4194304/3));
  const bytes=Uint8Array.from(atob(text),x=>x.charCodeAt(0));
  if (calendar) check(bytes.length===393216);
  if (!modules.has(file)) {
    const response=await fetch(new URL("./circuits/"+file,import.meta.url));
    if (!response.ok) throw Error("Cannot load the private proof verifier.");
    modules.set(file,await WebAssembly.compile(await response.arrayBuffer()));
  }
  verifyMapReceipt(modules.get(file),root,bytes,calendar?"private calendar":"camera");
}
export async function verifyCalendar(p,issuer,objects,known=new Map()) {
  if (p.camera_audit?.policy !== compactV2)
    throw Error("Unsupported camera format. This verifier requires MiniFASNet V2 evidence from preview 0.7.69 or a compatible recording.");
  const proofs=await timestampedSlots(p,issuer,objects,known);
  for (const [root,proof] of proofs) await receipt(cameraModule(compactV2),root,proof,objects,false);
  return proofs.length;
}

// Validate the private time ledger and return the face proofs still to verify.
export async function timestampedSlots(p,issuer,objects,known=new Map()) {
  const s=p.scoped_time, a=p.camera_audit;
  check(isCalendar(p) && p.engagement?.model===macModel);
  check(!p.sampled_activity?.samples?.length);
  if (p.kind!=="paper-contribution-v1") {
    check(p.finalized_at_precision==="utc-day" && Number.isSafeInteger(p.finalized_at) &&
          p.finalized_at>=0 && p.finalized_at%86400===86399);
    const todo=[p];
    while (todo.length) {
      const parent=todo.pop();
      for (const q of [parent,...(parent.team?.contributions??[]).map(envelope=>envelope.body)]) {
        check(!q.sampled_activity?.samples?.length);
        if (q.credited_seconds || q.camera_audit) check(isCalendar(q));
      }
      for (const c of [parent.continuity?.parent,parent.continuity?.base_certificate]) if (c) todo.push(c.payload);
    }
  }
  const full=s.policy===fullPolicy,paired=full || s.policy===pairedPolicy;
  exact(s,paired?"audit checkpoints chunks credential policy":"checkpoints chunks credential policy");
  if (paired) check(!Object.hasOwn(a,"sampling"));
  exact(a,Object.hasOwn(a,"sampling")?"policy sampling scope slots":"policy scope slots");
  const rows=s.checkpoints;
  check(Array.isArray(rows) && rows.length && Array.isArray(s.chunks));
  const stride=paired||s.chunks.some(c=>isFast(c.method))?1:32;
  check(s.chunks.length===Math.ceil(rows.length/stride));
  check(Array.isArray(p.nullifiers) && p.nullifiers.length===p.credited_seconds && p.credited_seconds>0 &&
    new Set(p.nullifiers).size===p.credited_seconds);
  const context=p.kind==="paper-contribution-v1" ? [p.issuer.registry_id,"team-contribution-v1",p.paper] :
    [p.registry_id,p.allocation_id,p.pdf_sha256];
  const legacy=await digest(encode(JSON.stringify(["calendar-proof-v1",...context])));
  const plan=paired?await pairedPlan(p,issuer,legacy):null;
  const work=encode(p.work_id);
  let pos=0,left=zero,prevtip=zero;
  for (const [i,chunk] of s.chunks.entries()) {
    check(full || chunk.method!==dualMethod);
    const ledger=chunk.method===ledgerMethod;
    if (ledger) check(s.policy===pairedPolicy && !plan.required.has(i));
    const prepared=ledger || (full && i!==plan.anchor && isFast(chunk.method));
    const binding=prepared?plan.prepared:paired?plan.challenge:legacy;
    const start=pos;
    const group=rows.slice(stride*i,stride*(i+1));
    const parts=[encode("PoHW/calendar/v1"),raw(s.credential),raw(issuer),word(work.length),work,binding,left,word(group.length)];
    for (const row of group) {
      exact(row,"activity camera count full kind");
      const {kind,full,camera,count,activity}=row;
      check(integer(kind,3) && typeof full==="boolean" && integer(count,60) && (kind<2 || !count));
      check(Array.isArray(camera) && ([1,3].includes(kind)?[3,5]:[0]).includes(camera.length));
      check(Array.isArray(activity) && activity.length<=count);
      parts.push(Uint8Array.of(kind,Number(full)));
      if (camera.length) {
        parts.push(Uint8Array.of(Number(camera.length===5)),...camera.map(raw));
        if (camera.length===5) {
          const key=await crypto.subtle.importKey("raw",raw(issuer),"Ed25519",false,["verify"]);
          check(await crypto.subtle.verify("Ed25519",key,pack([raw(camera[3]),raw(camera[4])]),
            pack([encode("PoHW/calendar-camera/v1"),raw(camera[1])])));
        }
      }
      parts.push(Uint8Array.of(count,activity.length));
      if (camera.length) {
        const name="private/"+issuer+"/"+camera[0];
        check(!known.has(name) || known.get(name)===camera[1]);
        known.set(name,camera[1]);
      }
      let n=0;
      for (const triple of activity) {
        check(Array.isArray(triple) && triple.length===3);
        const [length,mode,anchor]=triple;
        check(integer(length,30) && length && integer(mode,3) && (mode!==3 || (anchor===null && length===1)));
        parts.push(Uint8Array.of(length,mode),mode===3?zero:raw(anchor));
        n+=length;
      }
      check(n===count);
      for (let j=0;j<count;j++) parts.push(raw(p.nullifiers[pos++]));
    }
    const right=raw(chunk.end);
    parts.push(right);
    const journal=await digest(pack(parts));
    if (ledger) {
      await verifyLedger(journal,chunk,p.work_id,issuer,s.credential,group[0],p.nullifiers.slice(start,pos),left,prevtip,objects);
    } else if (isFast(chunk.method)) {
      if (paired) check(JSON.stringify(s.audit.receipts[i])===JSON.stringify([
        chunk.stamp?.signed_digest??null,chunk.batches.map(b=>[b.count,b.stamp.signed_digest])]));
      await verifyFast(journal,chunk,p.work_id,issuer,s.credential,group[0],p.nullifiers.slice(start,pos),left,prevtip,objects);
    } else {
      if (paired) check(s.audit.receipts[i]===null);
      exact(chunk,"end proof");
      await receipt("calendar-time.wasm?v=calendar-050",journal,chunk.proof,objects,true);
    }
    for (const row of group) if (row.camera.length) prevtip=raw(row.camera[1]);
    left=right;
  }
  check(pos===p.credited_seconds);
  const accepted=rows.filter(r=>r.kind===1);
  check(Array.isArray(a.slots) && accepted.length===a.slots.length && accepted.some(r=>r.full));
  const pool=accepted.flatMap((r,i)=>r.count?[i]:[]);
  const {samplePositions,sampleSize,checkedSeed}=await import("./sampled-time.js");
  const size=pool.length ? sampleSize(pool.length) : 0;
  let chosen=new Set(pool);
  if (paired) {
    const acceptedRows=rows.flatMap((r,i)=>r.kind===1?[i]:[]);
    chosen=new Set(acceptedRows.flatMap((i,k)=>plan.selected.has(i)?[k]:[]));
  } else if (pool.length-size>=5) {
    exact(a.sampling,"puzzle");
    const ordered=accepted.map(r=>[r.camera[1],r.count]);
    const challenge=await digest(encode(JSON.stringify(["PoHW/calendar/draw/v1",p.work_id,issuer,ordered])));
    const seed=await checkedSeed(challenge,a.sampling.puzzle);
    chosen=new Set((await samplePositions(pool.length,seed,size)).map(i=>pool[i]));
  } else check(!Object.hasOwn(a,"sampling"));
  if (![...chosen].some(i=>accepted[i].full)) chosen.add(accepted.findIndex(r=>r.full));
  const proofs=[];
  for (const [i,slot] of a.slots.entries()) {
    exact(slot,chosen.has(i)?"proof":"");
    if (chosen.has(i)) proofs.push([raw(accepted[i].camera[2]),slot.proof]);
  }
  return proofs;
}

// Keep the key and SHA-256 inputs reader-controlled. The author supplies only
// the commitments, detached signatures and proofs, never a JSON template.
import {checkTimestampSignature} from "./receipt-time.js";
import {checkCalendarProof} from "./continuity/honk.js?v=calendar-050";
import {macPolicy} from "./mac-activity.js?v=calendar-050";
import {checkFreeSignature} from "./freetsa.bundle.js";
const fastMethod="noir-opentsa-v1", dualMethod="noir-rfc3161-v1";
const isFast=method=>method===fastMethod || method===dualMethod;
const isFree=stamp=>stamp?.signed_digest?.length===128;
function signedDigest(stamp) {
  exact(stamp,"signature signed_digest");
  if (isFree(stamp)) return checkFreeSignature(stamp.signed_digest,stamp.signature);
  checkTimestampSignature(stamp.signed_digest,stamp.signature);
  return raw(stamp.signed_digest);
}
function words(bytes) {
  const view=new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength);
  return Array.from({length:bytes.length/8},(_,i)=>view.getBigUint64(i*8,false));
}
const hex=bytes=>Array.from(bytes,b=>b.toString(16).padStart(2,"0")).join("");
async function verifyFast(journal,chunk,work,issuer,credential,row,markers,left,prevtip,objects) {
  exact(chunk,"batches coverage end method proof stamp");
  const {camera,kind,full,activity}=row;
  check(typeof work==="string" && work.length===36 && /^[A-Za-z0-9_-]+$/.test(work));
  check(camera.length===([1,3].includes(kind)?5:0) && (chunk.stamp!==null)===(kind===1));
  const common=[...journal,...raw(chunk.coverage)];
  const entry=camera.length?pack(camera.map(raw)):pack([zero,prevtip,zero,zero,zero]);
  const values=[...common,...raw(credential),...left,...raw(chunk.end),...prevtip,...raw(issuer),
    ...encode(work),kind,Number(full),...entry,...(kind===1?signedDigest(chunk.stamp):zero)];

  let start=0, obs=0, before=zero;
  check(Array.isArray(chunk.batches) && chunk.batches.length<=markers.length);
  const free=isFree(chunk.stamp) || chunk.batches.some(b=>isFree(b.stamp));
  check(chunk.method===(free?dualMethod:fastMethod));
  await checkCalendarProof(await proofText(chunk.proof,objects),values,isFree(chunk.stamp)?"camera_free":"camera");
  for (const batch of chunk.batches) {
    exact(batch,"after count proof stamp");
    const n=batch.count;
    check(integer(n,markers.length-start) && n>0);
    const current=[], adjacency=[];
    while (adjacency.length<n) {
      check(obs<activity.length);
      const item=activity[obs++];
      current.push(item);
      adjacency.push(0,...Array(item[0]-1).fill(1));
    }
    check(adjacency.length===n);
    const tags=markers.slice(start,start+n);
    const body=JSON.stringify({
      activity:current,activity_model:macModel,credential,issuer,
      markers_sha256:hex(await digest(encode(JSON.stringify(tags)))),
      minute:12345678,policy:macPolicy,recording_commitment:hex(zero),work
    });
    check(body.length<=1271);
    const blocks=Math.ceil((body.length+9)/64);
    const template=new Uint8Array(1280), padded=new Uint8Array(60*32);
    template.set(encode(body)); template[body.length]=128;
    new DataView(template.buffer).setUint32(64*blocks-4,body.length*8,false);
    padded.set(pack(tags.map(raw)));
    const after=raw(batch.after);
    const inputs=[...common,...before,...after,...signedDigest(batch.stamp),n,...words(padded),
      ...adjacency,...Array(60-n).fill(0),...words(template),blocks,body.indexOf('"minute":')+9,
      body.indexOf('"recording_commitment":"')+'"recording_commitment":"'.length,body.indexOf(",")+1];
    await checkCalendarProof(await proofText(batch.proof,objects),inputs,isFree(batch.stamp)?"clock_free":"clock");
    before=after;
    start+=n;
  }
  check(start===markers.length && obs===activity.length);
}


export async function verifyLedger(journal,chunk,work,issuer,credential,row,markers,left,prevtip,objects) {
  exact(chunk,"coverage end method proof");
  const {kind,full,camera,count,activity}=row;
  check(chunk.method===ledgerMethod && [0,1].includes(kind) && camera.length===(kind?5:0) &&
    typeof work==="string" && /^[A-Za-z0-9_-]{36}$/.test(work));
  const prev=camera.length?raw(camera[1]):prevtip;
  const adjacent=activity.flatMap(([n])=>[0,...Array(n-1).fill(1)]);
  check(markers.length===count && adjacent.length===count);
  const padded=new Uint8Array(60*32);
  padded.set(pack(markers.map(raw)));
  const values=[...journal,...raw(chunk.coverage),...raw(credential),...left,...raw(chunk.end),...prevtip,
    ...raw(issuer),...encode(work),kind,Number(full),...(camera.length?raw(camera[0]):zero),...prev,
    ...(camera.length?raw(camera[2]):zero),count,...words(padded),...adjacent,...Array(60-count).fill(0),activity[0]?.[1]??3];
  await checkCalendarProof(await proofText(chunk.proof,objects),values,"ledger");
}
