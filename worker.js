self.onmessage = async ({data}) => {
  try {
    const {verify,signature} = await import("./verify.js?v=calendar-050");
    const {proofSource} = await import("./proof-objects.js?v=layers-053");
    const {readTransport} = await import("./portable.js?v=layers-053");
    const localObjects = proofSource(data.proofFiles);
    const first = await readTransport(data.certificate,data.trust,proofSource(data.proofFiles,data.manifestURL),signature);
    const extras = await Promise.all((data.histories||[]).map(file=>readTransport(file,data.trust,localObjects,signature)));
    const historyObjects = new Map(extras.map(x=>[x.cert,x.objects]));
    const audit = {strict:data.strict,owners:new Map(),credentials:new Map()};
    const result = await verify(data.pdf === null ? null : new Uint8Array(data.pdf),first.cert,data.trust,
      progress => self.postMessage({progress}),extras.map(x=>x.cert),audit,first.objects,historyObjects);
    if (data.exhaustive && result.scopedSeconds !== result.history.total) throw Error("Exhaustive timestamp evidence was required.");
    if (data.comparison?.length) {
      const [pdf,cert]=data.comparison;
      const {compareVerifiedHistories}=await import("./compare.mjs");
      const secondInput=await readTransport(cert,data.trust,proofSource(data.proofFiles,data.secondURL),signature);
      const secondAudit={strict:data.strict,owners:new Map(),credentials:new Map()};
      self.postMessage({progress:"Checking the second PDF and certificate…"});
      const second=await verify(pdf === null ? null : new Uint8Array(pdf),secondInput.cert,data.trust,
        progress=>self.postMessage({progress}),[],secondAudit,secondInput.objects);
      if (data.exhaustive && second.scopedSeconds !== second.history.total) throw Error("Exhaustive timestamp evidence was required for the comparison.");
      result.compared={...compareVerifiedHistories(audit,secondAudit),strict:audit.strict,scoped:second.scopedSeconds,total:second.history.total,hash:second.hash,edition:second.edition};
    }
    self.postMessage({result});
  } catch (err) {
    const error = err instanceof SyntaxError ? "The certificate or signed publication trailer is not valid JSON." :
      err.name === "PythonError" ? err.message.trim().split("\n").at(-1).replace(/^ValueError: /,"") :
      err instanceof TypeError ? "The certificate is incomplete or has malformed fields." : err.message;
    self.postMessage({error});
  }
};
