import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {readTransport} from "../portable.js";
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
