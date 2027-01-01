self.onmessage = async ({data}) => {
  try {
    const {verify,signature,defaultTrust} = await import("./verify.js?v=issuer-070");
    const {proofSource} = await import("./proof-objects.js?v=webrtc-061");
    const {readTransport,addIssuer} = await import("./portable.js?v=issuer-070");
    if (data.authenticate && !data.trust) throw Error("Choose an independent public key to authenticate the issuer.");
    if (data.strict && !data.trust?.scoped_credentials)
      throw Error("Strict verification requires an independently obtained recording-credential.json. Select it under Registry and recording credential.");
    const localObjects = proofSource(data.proofFiles);
    const first = await readTransport(data.certificate,data.trust,proofSource(data.proofFiles,data.manifestURL),signature,defaultTrust);
    const {trust} = first;
    if (!data.trust && first.cert?.payload?.registry_id !== trust.registry_id)
      throw Error("This older certificate needs its issuer’s public key. Select Authenticate issuer and supply the key from the issuing computer.");
    const extras = await Promise.all((data.histories||[]).map(file=>readTransport(file,trust,localObjects,signature)));
    const historyObjects = new Map(extras.map(x=>[x.cert,x.objects]));
    const audit = {strict:data.strict,owners:new Map(),credentials:new Map()};
    const result = await verify(data.pdf === null ? null : new Uint8Array(data.pdf),first.cert,trust,
      progress => self.postMessage({progress}),extras.map(x=>x.cert),audit,first.objects,historyObjects);
    if (data.exhaustive && result.scopedSeconds !== result.history.total) throw Error("Exhaustive timestamp evidence was required.");
    if (data.comparison?.length) {
      const [pdf,cert]=data.comparison;
      const {compareVerifiedHistories}=await import("./compare.mjs");
      const secondInput=await readTransport(cert,trust,proofSource(data.proofFiles,data.secondURL),signature);
      const secondAudit={strict:data.strict,owners:new Map(),credentials:new Map()};
      self.postMessage({progress:"Checking the second PDF and certificate…"});
      const second=await verify(pdf === null ? null : new Uint8Array(pdf),secondInput.cert,trust,
        progress=>self.postMessage({progress}),[],secondAudit,secondInput.objects);
      if (data.exhaustive && second.scopedSeconds !== second.history.total) throw Error("Exhaustive timestamp evidence was required for the comparison.");
      result.compared={...compareVerifiedHistories(audit,secondAudit),strict:audit.strict,scoped:second.scopedSeconds,total:second.history.total,hash:second.hash,edition:second.edition};
    }
    result.issuerKey = trust.public_key;
    result.keySource = data.trust ? "supplied" : trust === defaultTrust ? "project" : "embedded";
    if (data.authenticate && first.legacyFile) result.upgraded = addIssuer(first.legacyFile,trust);
    self.postMessage({result});
  } catch (err) {
    const error = err instanceof SyntaxError ? "The certificate or signed publication trailer is not valid JSON." :
      err.name === "PythonError" ? err.message.trim().split("\n").at(-1).replace(/^ValueError: /,"") :
      err instanceof TypeError ? "The certificate is incomplete or has malformed fields." : err.message;
    self.postMessage({error});
  }
};
