import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {addIssuer,readInputs,readTransport} from "../portable.js";
import {proofText} from "../proof-objects.js";

const content = "synthetic proof";
const sha256 = createHash("sha256").update(content).digest("hex");
const descriptor = {kind:"paper-presence-blob-v1", sha256, bytes:content.length};
const header = '{"kind":"paper-presence-portable-v1",\n"document":{"test":true},\n"objects":{\n';
const record = JSON.stringify(sha256) + ":" + JSON.stringify(content) + "\n";
const bundle = line => new Blob([header, line, "}}\n"]);
const external = () => assert.fail("Portable evidence must come from this file");
const open = file => readTransport(file, {}, external);
const good = await open(bundle(record));
assert.deepEqual(good.cert, {test:true});
assert.equal(await proofText(descriptor,good.objects),content);
const changed = await open(bundle(record.replace(content,"Synthetic proof")));
await assert.rejects(proofText(descriptor,changed.objects), /digest/);
const missing = await open(bundle(""));
await assert.rejects(proofText(descriptor,missing.objects), /Missing/);
await assert.rejects(open(bundle(record + "," + record)), /repeated/);
await assert.rejects(open(new Blob([header, record])), /Incomplete/);

// The grouped view must recover the exact signature input, even in mixed chains.
const legacy={payload:{kind:"attendance-allocation-v1",abstract_proofs:[]},signature:"old"};
const flat={kind:"attendance-allocation-v1",evidence_layout:"pohw-layers-v1",credited_seconds:1,
  nullifiers:["sample"],validator_policy:{},passive_liveness:{},engagement:{},history:[],
  continuity:{parent:legacy}};
const grouped={kind:flat.kind,evidence_layout:flat.evidence_layout,
  layer_1:{credited_seconds:1,nullifiers:flat.nullifiers,validator_policy:{},passive_liveness:{}},
  layer_2:{engagement:{}},layer_3:{history:[],continuity:flat.continuity}};
const file = payload => new Blob([header.replace('{"test":true}',JSON.stringify({payload})),record,"}}\n"]);
assert.deepEqual((await open(file(grouped))).cert.payload,flat);
for (const item of [flat,{...grouped,layer_1:null},{...grouped,credited_seconds:1},
    {...grouped,layer_2:{engagement:{},credited_seconds:1}},
    {...grouped,layer_4:{}},{...grouped,evidence_layout:"unknown"}])
  await assert.rejects(open(file(item)), /layout/);

const key = {registry_id:"demo",public_key:"ab".repeat(32)};
const pins = {...key,scoped_credentials:{[key.public_key]:"12".repeat(32)}};
const v1 = file({...grouped,registry_id:key.registry_id});
const v2 = addIssuer(v1,pins);
const read = (data,expected=null,fallback=null)=>readTransport(data,expected,external,null,fallback);
assert.deepEqual((await read(v2)).trust,key);
assert.deepEqual((await read(v2,pins)).trust,pins);
assert.equal((await read(v2)).legacyFile,null);
assert.equal((await read(v1,pins)).legacyFile,v1);
assert.deepEqual((await read(v2)).cert,(await read(v1,pins)).cert);
const wrong = {...key,public_key:"cd".repeat(32)};
const pair=(a,b,trust=null)=>readInputs({input:a,external},{input:b,external},trust,null,null);
for (const [a,b] of [[v1,v2],[await v2.arrayBuffer(),v1],[v1,await v2.arrayBuffer()],[v2,v2]]) {
  const [x,y]=await pair(a,b);
  assert.deepEqual(x.trust,key);
  assert.equal(x.trust,y.trust);
  assert.equal(Boolean(x.legacyFile),a===v1);
  assert.equal(Boolean(y.legacyFile),b===v1);
}
await assert.rejects(pair(v2,addIssuer(v1,wrong)),/expected registry/);
await assert.rejects(pair(v1,v2,wrong),/expected registry/);
assert.equal((await pair(v1,v2,pins))[1].trust,pins);
await assert.rejects(read(v2,wrong), /expected registry/);
await assert.rejects(read(v2,null,wrong), /pinned registry/);
await assert.rejects(read(addIssuer(v1,{...key,registry_id:"other"})), /signed registry/);
const text = await v2.text();
for (const change of ['"scoped_credentials":{},','"registry_id":"demo",','"private_key":"bad",']) {
  await assert.rejects(read(new Blob([text.replace('"issuer":{','"issuer":{'+change)])),/Invalid embedded issuer/);
}
