import {canonical} from '../verify.js?v=webrtc-061';
import {checkHonk} from './honk.js?v=webrtc-061';
const runtime=new URL('./runtime/',import.meta.url);
const binary=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
const decoder=new TextDecoder('utf-8',{fatal:true});
const require=(ok,msg)=>{if(!ok) throw Error(msg);};
let python, sigstore;
async function loadPolicy() {
  const {loadPyodide}=await import('./runtime/pyodide.mjs');
  const py=await loadPyodide({indexURL:runtime.href});
  for(const file of ['policy.py','plan.py']){
    const r=await fetch(new URL(file+'?v=webrtc-061',import.meta.url));
    require(r.ok,'Could not load the continuity verification policy.');
    py.runPython(await r.text());
  }
  return py;
}
async function loadSigstore(){
  await import('./runtime/wasm_exec.js');
  const go=new globalThis.Go();
  const r=await fetch(new URL('witness.wasm?v=webrtc-061',runtime));
  require(r.ok,'Could not load the witness verifier.');
  const {instance}=await WebAssembly.instantiate(await r.arrayBuffer(),go.importObject);
  void go.run(instance);
  return globalThis.verifyWitnessBundle;
}
function policy(py,expression,obj){
  py.globals.set('input_json',JSON.stringify(obj));
  try{return py.runPython(expression+'(unique_json(input_json))');}
  finally{py.globals.delete('input_json');}
}
const profiles = new Map([
  ['paper-presence/gemini-files/1',{provider:'gemini',count:5,profile:true}],
  ['paper-presence/openai-files/1',{provider:'openai',count:5,profile:'provider'}],
  ['paper-presence/claude-files/1',{provider:'claude',count:4,profile:'provider'}],
]);
async function witness(sessions,evidence,repo,signature,files) {
  require(evidence?.repository===repo && /^[1-9][0-9]*$/.test(evidence.run) && /^[1-9][0-9]*$/.test(evidence.repository_id),'Witness run identity mismatch.');
  const checkBundle=await (sigstore??=loadSigstore());
  const records={};
  let profile=files?.profile ?? false;
  for(const name of ['ready','receipt']){
    const bytes=binary(evidence.artifacts[name+'.json']), bundle=binary(evidence.artifacts[name+'.sigstore.json']);
    require(bytes.length<=256000 && bundle.length<=256000,'Witness artifact exceeds the protocol limit.');
    records[name]=JSON.parse(decoder.decode(bytes));
    // The ready record can only select a pinned identity. Require both bundles
    // under that same identity and still enforce the provider-specific policy.
    if(name==='ready' && Object.hasOwn(records.ready,'transport')) {
      require(files && records.ready.transport==='pohw-files-direct-v1' &&
        /^[a-f0-9]{64}$/.test(records.ready.answer_sha256) &&
        /^[a-f0-9]{64}$/.test(records.ready.client_key),'Invalid direct witness identity.');
      profile='direct';
    }
    const error=checkBundle(bytes,decoder.decode(bundle),repo,evidence.repository_id,evidence.run,profile);
    require(error==='','GitHub witness attestation failed. '+error);
    if(name==='ready')records.digest=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',bytes)),b=>b.toString(16).padStart(2,'0')).join('');
  }
  const {ready,receipt,digest}=records;
  const purpose=files?.profile==='provider'?'paper-presence-provider-files-v1':files?'paper-presence-gemini-files-v1':'paper-presence-continuity-v1';
  const recorded=files?receipt.sessions:[receipt.session];
  if (files) require(ready.provider===files.provider && receipt.provider===files.provider &&
    receipt.repository===repo && receipt.repository_id===ready.repository_id && sessions.length===files.count,
    'Wrong file witness identity.');
  require(ready.purpose===purpose && receipt.purpose===ready.purpose &&
    ready.repository===repo && ready.repository_id===evidence.repository_id && ready.run_id===evidence.run &&
    ready.run_attempt==='1' && receipt.run_id===ready.run_id && receipt.run_attempt===ready.run_attempt &&
    receipt.notary_key===ready.notary_key && sessions.every(s=>ready.provider===s.body.provider) &&
    receipt.ready_sha256===digest && canonical(recorded)===canonical(sessions),'Witness receipt does not authenticate this API session.');
  for(const session of sessions) await signature(ready.notary_key,session.signature,session.body);
}
export async function verifyLink(p,trust,signature,progress){
  const py=await (python??=loadPolicy());
  const endorsements=JSON.parse(policy(py,'(lambda p: json.dumps(plan_link(p)))',p));
  for(const e of endorsements) await signature(trust.public_key,e.signature,e.body);
  const c=p.continuity;
  if(c.base_certificate) await signature(trust.public_key,c.base_certificate.signature,c.base_certificate.payload);
  for(const proof of c.comparisons){
    progress('Checking GitHub witness for '+proof.model+'…');
    const files = profiles.get(c.evaluation_policy);
    const sessions = files ? proof.sessions : [proof.session];
    await witness(sessions,proof.github_witness,c.github_repository,signature,files);
    const source=policy(py,'circuit',proof);
    const hashes=[...proof.source_commitments,...sessions.flatMap(s=>[s.body.sent,s.body.received])];
    await checkHonk(source,proof.proof,hashes,progress);
  }
  return {provider:c.provider,model:c.model,files:profiles.has(c.evaluation_policy),comparisons:c.comparisons.length};
}
