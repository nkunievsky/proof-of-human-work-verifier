import {encode, decode} from './runtime/msgpack.mjs';
const asset = name => new URL('./runtime/'+name,import.meta.url);
let engine, loadedPoints = 0;
async function bytes(url,options) {
  const r = await fetch(url,options);
  if (!r.ok) throw Error('Unable to load a continuity verification asset.');
  return new Uint8Array(await r.arrayBuffer());
}

// The tagged bb 6.0.0 C ABI takes one named MessagePack command and returns a tagged response.
async function initialize() {
  const memory = new WebAssembly.Memory({initial:37,maximum:65536});
  const view = () => new DataView(memory.buffer);
  const imports = {env:{memory,logstr(){},throw_or_abort_impl(address) {
    const data=new Uint8Array(memory.buffer), end=data.indexOf(0,address);
    throw Error('Continuity verifier: '+new TextDecoder().decode(data.subarray(address,Math.min(address+300,end))));
  }},wasi_snapshot_preview1:{
    clock_time_get(clock,precision,out){view().setBigUint64(out,BigInt(Date.now())*1000000n,true);return 0;},
    proc_exit(){throw Error('Continuity verifier stopped.');},
    random_get(out,len){for(let i=0;i<len;i+=65536) crypto.getRandomValues(new Uint8Array(memory.buffer,out+i,Math.min(len-i,65536)));return 0;}
  }};
  const {instance} = await WebAssembly.instantiate(await bytes(asset('bb.wasm')),imports);
  const wasm=instance.exports;
  wasm._initialize();
  return (name,command,expected=name+'Response')=>{
    const input=encode([[name,command]]), ptr=wasm.bbmalloc(input.length), output=wasm.bbmalloc(8);
    let allocated=0;
    try {
      new Uint8Array(memory.buffer).set(input,ptr);
      view().setBigUint64(output,0n,true);
      wasm.bbapi(ptr,input.length,output,output+4);
      allocated=view().getUint32(output,true);
      const [tag,result]=decode(new Uint8Array(memory.buffer,allocated,view().getUint32(output+4,true)).slice(),{maxBinLength:0x40000000});
      if (tag!==expected) throw Error(result?.message || 'Unexpected Barretenberg response.');
      return result;
    } finally {
      if(allocated) wasm.bbfree(allocated);
      wasm.bbfree(output); wasm.bbfree(ptr);
    }
  };
}

async function loadCRS(call,n) {
  if (loadedPoints>=n) return;
  if (!Number.isSafeInteger(n)||n<1||n>2**24) throw Error('Circuit exceeds the browser CRS limit.');
  const points=2**Math.max(16,Math.ceil(Math.log2(n)));
  const pinned=await (await fetch(asset('srs.json'))).json();
  const buffer=new Uint8Array(points*32);
  let start=0;
  for(let p=16;2**p<=points;p++) {
    const end=(2**p)*32;
    const chunk=p<=20 ? await bytes(asset('srs-'+p+'.bin')) :
      await bytes('https://crs.aztec-cdn.foundation/g1_compressed.dat',{headers:{Range:'bytes='+start+'-'+(end-1)},credentials:'omit'});
    const hash=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',chunk)),b=>b.toString(16).padStart(2,'0')).join('');
    if(chunk.length!==end-start || hash!==pinned[p]) throw Error('Public CRS chunk differs from its pinned digest.');
    buffer.set(chunk,start);start=end;
  }
  call('SrsInitSrs',{num_points:points,points_buf:buffer,g2_point:await bytes(asset('g2.bin'))});
  loadedPoints=points;
}

const settings={ipa_accumulation:false,oracle_hash_type:'keccak',disable_zk:false,optimized_solidity_verifier:false};
const binary=s=>Uint8Array.from(atob(s), c=>c.charCodeAt(0));
export async function checkHonk(source,proof,hashes,progress) {
  const {createFileManager,compile_program}=await import('./runtime/noir.mjs');
  const fm=createFileManager('/');
  const write=(p,s)=>fm.writeFile(p,new Blob([s]).stream());
  await write('Nargo.toml','[package]\nname="continuity"\ntype="bin"\nauthors=[]\n');
  await write('src/main.nr',source);
  progress('Compiling the prescribed continuity circuit…');
  const result=await compile_program(fm,'/',()=>{},()=>{});
  const stream=new Blob([binary(result.program.bytecode)]).stream().pipeThrough(new DecompressionStream('gzip'));
  const circuit={name:'continuity',bytecode:new Uint8Array(await new Response(stream).arrayBuffer())};
  const call=await (engine??=initialize());
  const info=call('CircuitStats',{circuit:{...circuit,verification_key:new Uint8Array()},settings,include_gates_per_opcode:false},'CircuitInfoResponse');
  progress('Deriving the continuity verification key…');
  await loadCRS(call,info.num_gates_dyadic);
  const key=call('CircuitComputeVk',{circuit,settings}).bytes;
  const raw=binary(proof);
  if (!raw.length||raw.length%32||![4,10,12].includes(hashes.length)||!hashes.every(x=>/^[a-f0-9]{64}$/.test(x))) throw Error('Malformed continuity proof or public inputs.');
  const inputs=hashes.flatMap(h=>h.match(/../g).map(pair=>{const field=new Uint8Array(32);field[31]=parseInt(pair,16);return field;}));
  const fields=Array.from({length:raw.length/32},(_,i)=>raw.subarray(i*32,(i+1)*32));
  progress('Verifying the continuity proof…');
  if(call('CircuitVerify',{verification_key:key,public_inputs:inputs,proof:fields,settings}).verified!==true) throw Error('Continuity proof failed verification.');
}

// The verification key shipped with this reader fixes the complete SWELL circuit.
export async function checkMacSwellProof(proof, values) {
  return checkFixedProof(proof,values,'mac-swell','381bc922e281af01bfcbb9c8bfa8257f4f6719bc253eb0d593d09838b755c98a');
}
export async function checkSwellProof(proof, values) {
  return checkFixedProof(proof,values,'swell','f2d9cac4f712c14344d28cd944278100962ee82daabbc36a0fad3f5579d16354');
}
export async function checkSampledSecondProof(proof,values) {
  return checkFixedProof(proof,Array.from(values),'sampled-second','9c5c5d645e1faaabf1ea4f7634a6260fc01fbc5347d2650a1c86c40d3f69e62b');
}
export async function checkReceiptProof(proof,values) {
  return checkFixedProof(proof,values,'receipt-time','9a2746d79468c17141eae81c1fdd4166a764de5fc4503bdb2a55f3d789568510');
}
export async function checkReceiptBatchProof(proof,values) {
  return checkFixedProof(proof,values,'receipt-batch','3d6ca16ddd274d3b5b6f86a4f1d474c2540c5397cb55bfdd2f3495027be65d27');
}
export async function checkScopedProof(proof,values,width=8) {
  if(width===60) return checkFixedProof(proof,values,'scoped-60','8405d2d7dd5f47f777e86a00d365f727c424a45752dcf39be66bd71785b2ca09');
  if(width===30) return checkFixedProof(proof,values,'scoped-30','e4b6775ddfe99e738f396916d824d69dabff56982d112074e2cf4791ef2d7435');
  if(width!==8) throw Error('Invalid scoped proof width');
  return checkFixedProof(proof,values,'scoped','2be35b5e7af90f06dc1369c6b9e078b965d4babae8488c0a64e7e8a618c5ff38');
}
const pinnedKeys = new Map();
async function fixedKey(name,expected) {
  if (pinnedKeys.has(expected)) return pinnedKeys.get(expected);
  const url=new URL('../circuits/'+name+'.key',import.meta.url);
  const key=await bytes(url);
  const fingerprint=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',key)),b=>b.toString(16).padStart(2,'0')).join('');
  if (fingerprint!==expected) throw Error('Invalid installed proof verification key');
  pinnedKeys.set(expected,key);
  return key;
}
async function checkFixedProof(proof,values,name,expected) {
  const key=await fixedKey(name,expected);
  const call=await (engine??=initialize());
  await loadCRS(call,131072);
  const raw=binary(proof);
  if (!raw.length || raw.length>65536 || raw.length%32) throw Error('Invalid proof length');
  const inputs=values.map(v=>{
    const field=new Uint8Array(32);
    new DataView(field.buffer).setBigUint64(24,BigInt(v),false);
    return field;
  });
  const fields=Array.from({length:raw.length/32},(_,i)=>raw.subarray(i*32,(i+1)*32));
  if(call('CircuitVerify',{verification_key:key,public_inputs:inputs,proof:fields,settings}).verified!==true)
    throw Error('Private computation proof failed verification.');
}

export function checkCalendarProof(proof, values, kind) {
  if (kind==="ledger") return checkFixedProof(proof,values,"calendar-ledger",
    "9573132e017dd9b1bd1b2f936d21c0e869784b20d24887623710414031ced223");
  if (kind==="clock_free") return checkFixedProof(proof,values,"calendar-clock_free",
    "982f3fcb37599b3f5eb0feb1b6e888baf6741bad56c55d79fe82bb75faefb8f0");
  if (kind==="camera_free") return checkFixedProof(proof,values,"calendar-camera_free",
    "32d61ff43aa2f99f24170a7f88e01452f6ddaa0abf4aee6983e69e4d2cb1144a");
  if (kind==="clock") return checkFixedProof(proof,values,"calendar-clock",
    "18793cb845bb400f49c122c9c156e6ba9572b57d3a03cb4af6a8be7c9b963c0d");
  if (kind==="camera") return checkFixedProof(proof,values,"calendar-camera",
    "510dc09a0674abb7ec829b2c1f25074d65fdde808f3db6fbe40c1148e687a2ea");
  throw Error("Unknown calendar circuit.");
}
