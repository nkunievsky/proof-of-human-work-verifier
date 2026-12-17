self.onmessage = async ({data}) => {
  try {
    const {verify,signature} = await import("./verify.js?v=reader-2");
    const {proofSource,openCertificate} = await import("./proof-objects.js");
    const localObjects = proofSource(data.proofFiles);
    const objects = data.manifestURL ? proofSource(data.proofFiles,data.manifestURL) : localObjects;
    const audit = {strict:data.strict,owners:new Map(),credentials:new Map()};
    const result = await verify(data.pdf === null ? null : new Uint8Array(data.pdf),await openCertificate(data.certificate,data.trust,objects,signature),data.trust,
      progress => self.postMessage({progress}), await Promise.all((data.histories||[]).map(x=>openCertificate(x,data.trust,localObjects,signature))),audit,objects,localObjects);
    if (data.exhaustive && result.scopedSeconds !== result.history.total) throw Error("Exhaustive timestamp evidence was required.");
    if (data.comparison?.length) {
      const [pdf,cert]=data.comparison;
      const {compareVerifiedHistories}=await import("./compare.mjs");
      const secondObjects=data.secondURL ? proofSource(data.proofFiles,data.secondURL) : localObjects;
      const secondAudit={strict:data.strict,owners:new Map(),credentials:new Map()};
      self.postMessage({progress:"Checking the second PDF and certificate…"});
      const second=await verify(pdf === null ? null : new Uint8Array(pdf),await openCertificate(cert,data.trust,secondObjects,signature),data.trust,
        progress=>self.postMessage({progress}),[],secondAudit,secondObjects);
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
