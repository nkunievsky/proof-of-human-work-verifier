// The portable transport is valid JSON. Each evidence member occupies one line,
// so local files can be indexed without materializing every proof in memory.
import {openCertificate} from "./proof-objects.js?v=layers-053";

const header = '{"kind":"paper-presence-portable-v1",\n';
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

export async function readTransport(input, trust, external, signature) {
  const file=input instanceof Blob ? input : new Blob([input]);
  if (await file.slice(0,header.length).text() !== header) {
    if (file.size>64*1024*1024) throw Error("This legacy certificate exceeds the 64 MiB single-JSON limit.");
    return {cert:await openCertificate(await file.arrayBuffer(),trust,external,signature),objects:external};
  }
  let number=0, metadata, closed=false;
  const records=new Map();
  for await (const [start,end] of lines(file)) {
    number++;
    if (number===1) continue;
    if (closed) throw Error("Unexpected trailing certificate data.");
    if (number===2) {
      const line=await file.slice(start,end).text();
      if (!line.startsWith('"document":') || !line.endsWith(',')) throw Error("Malformed portable certificate header.");
      metadata=bytes.encode(line.slice(11,-1));
    } else if (number===3) {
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
  return {cert:await openCertificate(metadata,trust,objects,signature),objects};
}
