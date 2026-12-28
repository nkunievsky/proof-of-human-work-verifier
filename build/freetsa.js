// Web Crypto's ECDSA API hashes the message again. Verify the exact prehash
// exposed by the private SHA-512 circuit against the pinned FreeTSA leaf.
import {p384} from "@noble/curves/nist.js";
const key="04a215e1a1b2d6cb8718b1d28e1402e98d4b01d452539edc306fb3c7d8b39f34"+
  "c000d6e7da2a1920b1d796e9eb54d29979302e6d495b8f179db2cb8b33fa66d8"+
  "dcbec855dc7f6ecf66d2e77b200d7860d702db22102dada0be7c70b2b477ae55ab";

export function checkFreeSignature(prehash,signature) {
  if (typeof prehash!=="string" || !/^[0-9a-f]{128}$/.test(prehash) ||
      typeof signature!=="string" || !/^[A-Za-z0-9+/]{128}$/.test(signature))
    throw Error("Invalid FreeTSA receipt fields.");
  const pair=Uint8Array.from(atob(signature),b=>b.charCodeAt(0));
  const bytes=Uint8Array.from(prehash.match(/../g),b=>parseInt(b,16));
  if (!p384.verify(pair,bytes,key,{format:"compact",prehash:false,lowS:false}))
    throw Error("FreeTSA signature verification failed.");
  return bytes;
}
