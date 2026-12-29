import {parseDocument} from "./certificate-layout.mjs?v=files-054";
// A signed descriptor contains only a digest and a length. File and URL locations
// come exclusively from the reader's selection. Read at most one object per call.
const maxBytes = 8 * 1024 * 1024;
const filename = /^pp-[0-9a-f]{64}\.blob$/;
const decoder = new TextDecoder("utf-8",{fatal:true,ignoreBOM:true});

export function proofSource(files=[], manifestURL=null) {
  const local = new Map();
  for (const file of files) {
    if (filename.test(file.name) && !local.has(file.name)) local.set(file.name,file);
  }
  const base = manifestURL && new URL(manifestURL);
  if (base && (base.protocol !== "https:" || base.username || base.password))
    throw Error("Choose an HTTPS certificate link without credentials.");
  return async (name,size) => {
    const file = local.get(name);
    if (file) {
      if (file.size !== size) throw Error("Incorrect proof object length: "+name);
      return new Uint8Array(await file.arrayBuffer());
    }
    if (!base) throw Error("Missing proof object "+name+". Select the exported evidence folder.");
    const target = new URL(name,base);
    const response = await fetch(target,{credentials:"omit",redirect:"error",referrerPolicy:"no-referrer"});
    if (!response.ok || !response.body) throw Error("Unable to read proof object "+name+" beside the certificate.");
    const bytes = new Uint8Array(size), reader = response.body.getReader();
    let offset = 0;
    for (;;) {
      const {done,value} = await reader.read();
      if (done) break;
      if (value.byteLength > size-offset) {
        await reader.cancel();
        throw Error("Proof object exceeds its signed length.");
      }
      bytes.set(value,offset);
      offset += value.length;
    }
    if (offset !== size) throw Error("Incomplete proof object.");
    return bytes;
  };
}

export function validateDescriptor(value) {
  if (!value || value.kind !== "paper-presence-blob-v1" ||
      Object.keys(value).sort().join() !== "bytes,kind,sha256" ||
      typeof value.sha256 !== "string" || !/^[0-9a-f]{64}$/.test(value.sha256) ||
      !Number.isSafeInteger(value.bytes) || value.bytes < 1 || value.bytes > maxBytes)
    throw Error("Invalid proof object descriptor.");
}
async function objectBytes(value,source) {
  validateDescriptor(value);
  if (!source) throw Error("Proof object unavailable for this certificate.");
  const bytes = await source("pp-"+value.sha256+".blob",value.bytes);
  if (bytes.byteLength !== value.bytes) throw Error("Incorrect proof object length.");
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256",bytes));
  if (Array.from(digest,b=>b.toString(16).padStart(2,"0")).join("") !== value.sha256)
    throw Error("Proof object differs from its signed digest.");
  return bytes;
}

export async function proofText(value,source) {
  if (typeof value === "string") return value;
  return decoder.decode(await objectBytes(value,source));
}

const pagedKind = "paper-presence-paged-certificate-v1";

export async function openCertificate(bytes,trust,source,signature) {
  const document = parseDocument(decoder.decode(bytes));
  if (document?.kind !== pagedKind) return document;
  const m = document.manifest;
  if (Object.keys(document).sort().join() !== "kind,manifest,signature" ||
      !m || Object.keys(m).sort().join() !== "bytes,pages,policy,registry_id,sha256" ||
      m.policy !== pagedKind || m.registry_id !== trust.registry_id ||
      !Number.isSafeInteger(m.bytes) || m.bytes <= maxBytes ||
      typeof m.sha256 !== "string" || !/^[0-9a-f]{64}$/.test(m.sha256) ||
      !Array.isArray(m.pages) || m.pages.length !== Math.ceil(m.bytes/maxBytes)) throw Error("Invalid paged certificate manifest.");
  await signature(trust.public_key,document.signature,m);
  // Verify all descriptor sizes before any URL or file is read.
  for (const [i,page] of m.pages.entries()) {
    validateDescriptor(page);
    if (page.bytes !== Math.min(maxBytes,m.bytes-i*maxBytes)) throw Error("Invalid certificate page size.");
  }
  const {sha256} = await import("./engine.bundle.js");
  const hash = sha256.create(), decode = new TextDecoder("utf-8",{fatal:true,ignoreBOM:true}), text = [];
  for (const page of m.pages) {
    const block = await objectBytes(page,source);
    hash.update(block);
    text.push(decode.decode(block,{stream:true}));
  }
  if (Array.from(hash.digest(),b=>b.toString(16).padStart(2,"0")).join("") !== m.sha256)
    throw Error("Certificate pages differ from the signed digest.");
  text.push(decode.decode());
  const inner = parseDocument(text.join(""));
  if (inner?.payload?.registry_id !== trust.registry_id) throw Error("Paged certificate registry differs from its issuer.");
  return inner;
}
