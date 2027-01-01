// The portable transport is valid JSON. Each evidence member occupies one line,
// so local files can be indexed without materializing every proof in memory.
import {openCertificate} from "./proof-objects.js?v=files-054";

const header = '{"kind":"paper-presence-portable-v1",\n';
const issuerHeader = '{"kind":"paper-presence-portable-v2",\n';
const issuerPattern = /^"issuer":\{"registry_id":"([A-Za-z0-9._-]{1,128})","public_key":"([a-f0-9]{64})"\},$/;
const maxLine = 6 * 8 * 1024 * 1024 + 128;
const utf8 = new TextDecoder("utf-8", {fatal:true});
const bytes = new TextEncoder();

async function* lines(blob) {
  let start=0, offset=0;
  const reader=blob.stream().getReader();
  try {
    for (;;) {
      const {value,done}=await reader.read();
      if (done) break;
      let i=0;
      while (i < value.length) {
        const newline=value.indexOf(10,i);
        if (newline < 0) break;
        const end=offset+newline;
        if (end-start>maxLine) throw Error("Portable certificate record is too large.");
        yield [start,end];
        start=end+1;
        i=newline+1;
      }
      offset+=value.length;
      if (offset-start>maxLine) throw Error("Portable certificate record is too large.");
    }
    if (start!==offset) throw Error("Incomplete portable certificate.");
  } finally { reader.releaseLock(); }
}

// Only call after the complete v1 file has passed verification with the reader's key.
export function addIssuer(file, key) {
  const line = '"issuer":'+JSON.stringify({registry_id:key.registry_id,public_key:key.public_key})+',';
  if (!issuerPattern.test(line)) throw Error("Cannot export this registry ID or public key.");
  return new Blob([issuerHeader,line,"\n",file.slice(header.length)],{type:"application/json"});
}

// A recent export can supply the common public key for an older one in either
// position. Both certificates must still verify under that same key.
export async function readInputs(first, second, trust, signature, fallback) {
  const open = ({input, external}, key) => readTransport(input, key, external, signature, fallback);
  if (!second) return [await open(first, trust)];
  const hasKey = async ({input}) => {
    const prefix = input.slice(0, issuerHeader.length);
    return (prefix instanceof Blob ? await prefix.text() : utf8.decode(prefix)) === issuerHeader;
  };
  const reverse = !trust && !(await hasKey(first)) && await hasKey(second);
  const a = await open(reverse ? second : first, trust);
  const b = await open(reverse ? first : second, a.trust);
  return reverse ? [b,a] : [a,b];
}

export async function readTransport(input, trust, external, signature, fallback) {
  const file=input instanceof Blob ? input : new Blob([input]);
  const start = await file.slice(0,header.length).text();
  const embedded = start === issuerHeader;
  if (!embedded) trust ??= fallback;
  if (!embedded && start !== header) {
    if (file.size>64*1024*1024) throw Error("This legacy certificate exceeds the 64 MiB single-JSON limit.");
    return {cert:await openCertificate(await file.arrayBuffer(),trust,external,signature),objects:external,trust};
  }
  let number=0, metadata, closed=false;
  const records=new Map();
  for await (const [start,end] of lines(file)) {
    number++;
    if (number===1) continue;
    if (closed) throw Error("Unexpected trailing certificate data.");
    if (embedded && number===2) {
      if (end-start>512) throw Error("Invalid embedded issuer.");
      const match = issuerPattern.exec(await file.slice(start,end).text());
      if (!match) throw Error("Invalid embedded issuer. A registry ID and public signing key are required.");
      const [,registry_id,public_key] = match;
      // An embedded key can never supply recording-credential pins or replace a reader's key.
      if (fallback?.registry_id === registry_id && fallback.public_key !== public_key)
        throw Error("The certificate conflicts with the verifier’s pinned registry key.");
      if (trust && (trust.registry_id!==registry_id || trust.public_key!==public_key))
        throw Error("The certificate does not match the expected registry ID and public key.");
      trust ??= {registry_id,public_key};
    } else if (number===(embedded ? 3 : 2)) {
      const line=await file.slice(start,end).text();
      if (!line.startsWith('"document":') || !line.endsWith(',')) throw Error("Malformed portable certificate header.");
      metadata=bytes.encode(line.slice(11,-1));
    } else if (number===(embedded ? 4 : 3)) {
      if (await file.slice(start,end).text() !== '"objects":{') throw Error("Missing portable proof index.");
    } else if (end-start===2 && await file.slice(start,end).text()==='}}') {
      closed=true;
    } else {
      const comma=records.size ? ',' : '';
      const prefix=await file.slice(start,Math.min(end,start+comma.length+67)).text();
      const digest=prefix.slice(comma.length+1,comma.length+65);
      if (!/^[0-9a-f]{64}$/.test(digest) || prefix!==comma+'"'+digest+'":' || records.has(digest))
        throw Error("Invalid or repeated portable proof record.");
      records.set(digest,file.slice(start+prefix.length,end));
    }
  }
  if (!closed || !metadata) throw Error("Incomplete portable certificate.");
  async function objects(name,size) {
    const record=records.get(name.slice(3,-5));
    if (!record || record.size>6*size+2) throw Error("Missing or invalid proof inside the certificate.");
    const value=JSON.parse(utf8.decode(await record.arrayBuffer()));
    if (typeof value!=="string") throw Error("Invalid portable proof text.");
    return bytes.encode(value); // The caller checks length and SHA-256 against the signed descriptor.
  }
  const cert=await openCertificate(metadata,trust,objects,signature);
  if (embedded && cert?.payload?.registry_id !== trust.registry_id)
    throw Error("The embedded issuer differs from the signed registry.");
  return {cert,objects,trust,legacyFile:embedded ? null : file};
}
