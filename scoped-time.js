import {pairedPolicy,coverage} from "./paired-audit.js?v=calendar-050";
import {isCalendar,verifyCalendar} from "./calendar-proof.js?v=calendar-050";
import {proofText} from "./proof-objects.js";
import {canonical} from './verify.js?v=calendar-050';
import {checkScopedProof} from './continuity/honk.js?v=calendar-050';
import {checkPrivateTime, isPrivateTime} from "./private-time.mjs";
import {macPolicy,macModel} from "./mac-activity.js?v=calendar-050";
const encoder = new TextEncoder();
const hashPattern = /^[0-9a-f]{64}$/;
const legacy = 'utc-second-sha256-freetsa-honk-v1';
const current = 'utc-second-sha256-rfc3161-honk-v2';
const sha = async bytes => Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',bytes)),b=>b.toString(16).padStart(2,'0')).join('');
export async function checkScopedTime(body,issuer,pins,credentials,objects,known) {
  const report=body.scoped_time;
  const fail=()=>{throw Error('Missing or invalid timestamped second proof or recording credential.');};
  const hidden=isCalendar(body);
  if ((hidden || report?.policy===macPolicy)!==(body.engagement?.model===macModel)) fail();
  if (report===undefined) {
    if (pins?.[issuer] && body.credited_seconds) fail();
    return 0;
  }
  const id=report?.credential;
  if ((!hidden && ![legacy,current,macPolicy].includes(report?.policy) && !isPrivateTime(report?.policy)) || !hashPattern.test(id) ||
      (pins?.[issuer]!==undefined && pins[issuer]!==id) || (credentials.has(issuer) && credentials.get(issuer)!==id)) fail();
  credentials.set(issuer,id);
  if (hidden) {
    await verifyCalendar(body,issuer,objects,known);
    return report.policy===pairedPolicy ? coverage(body).direct : body.credited_seconds;
  }
  if (isPrivateTime(report.policy)) return checkPrivateTime(body,issuer,canonical);
  const {cameraTimestamp}=await import('./engine.bundle.js');
  let pos=0, previous=-1;
  for(const b of report.checkpoints) {
    const {minute,count,recording_commitment}=b;
    const width = Object.hasOwn(b,'proof_width') ? b.proof_width : 8;
    if (Object.hasOwn(b,'proof_width') && (count<=8 || width!==(count<=30 ? 30 : 60))) fail();
    if (!Number.isInteger(minute)||minute<0||minute>=2**32||minute<previous||!Number.isInteger(count)||count<1||count>60||
        count+pos>body.nullifiers.length||!hashPattern.test(recording_commitment)||!Array.isArray(b.proofs)||b.proofs.length!==Math.ceil(count/width)) fail();
    previous=minute;
    const markers=body.nullifiers.slice(pos,pos+count);
    const policy=Object.hasOwn(b,'policy') ? b.policy : report.policy;
    const authority=Object.hasOwn(b,'authority') ? b.authority : (policy===legacy ? 'freetsa' : null);
    if ((policy!==report.policy && !(report.policy===current && policy===legacy)) ||
        (policy===legacy && authority!=='freetsa') || !['freetsa','opentsa'].includes(authority)) fail();
    const entry={policy,credential:id,issuer,work:body.work_id,minute,recording_commitment,
                 markers_sha256:await sha(encoder.encode(canonical(markers)))};
    if (policy===macPolicy) Object.assign(entry,{activity_model:macModel,activity:b.activity});
    const issued=Math.floor(await cameraTimestamp(encoder.encode(canonical(entry)),b,authority)/1000);
    const delta=issued-minute*60;
    if (!Number.isSafeInteger(delta)||delta<1||delta>75) fail();
    for(let i=0;i<count;i+=width) {
      const block=markers.slice(i,i+width);
      const words=block.flatMap(h=>h.match(/.{16}/g).map(x=>BigInt('0x'+x)));
      while(words.length<4*width) words.push(0n);
      await checkScopedProof(await proofText(b.proofs[i/width],objects),[...id.match(/../g).map(x=>parseInt(x,16)),minute,Math.min(59,delta-1),block.length,...words],width);
    }
    pos+=count;
  }
  if(pos!==body.nullifiers.length) fail();
  return pos;
}
