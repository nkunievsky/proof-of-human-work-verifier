const form = document.querySelector("#verify-form");
const result = document.querySelector("#result");
const keyInput = document.querySelector("#key");
const sources = new Map();
let worker, controller, downloadURL, generation = 0;
function clear() {
  generation++;
  if (downloadURL) URL.revokeObjectURL(downloadURL);
  downloadURL = null;
  worker?.terminate();
  worker = null;
  controller?.abort();
  result.hidden = true;
  result.replaceChildren();
}

function createSource(id,label,accept,container="#inputs") {
  const field = document.createElement("fieldset");
  field.innerHTML = '<legend></legend><div class="mode"><button type="button">File</button><button type="button">Link</button></div><input type="file"><input type="url" placeholder="https://…" autocomplete="off" spellcheck="false">';
  field.querySelector("legend").textContent = label + (id.endsWith("pdf") ? " (optional)" : "");
  const [fileButton,linkButton] = field.querySelectorAll("button");
  const [file,url] = field.querySelectorAll("input");
  file.accept = accept;
  file.setAttribute("aria-label",label+" file");
  url.setAttribute("aria-label",label+" link");
  function select(link) {
    clear();
    file.hidden = file.disabled = link;
    url.hidden = url.disabled = !link;
    fileButton.setAttribute("aria-pressed",String(!link));
    linkButton.setAttribute("aria-pressed",String(link));
  }
  fileButton.onclick = () => select(false);
  linkButton.onclick = () => {select(true); url.focus();};
  select(false);
  sources.set(id,{label,file,url});
  document.querySelector(container).append(field);
}
createSource("certificate","Certificate",".json,application/json");
createSource("pdf","Paper PDF",".pdf,application/pdf");
createSource("second-cert","Second certificate",".json,application/json","#second-inputs");
createSource("second-pdf","Second paper PDF",".pdf,application/pdf","#second-inputs");
form.addEventListener("input",clear);
let comparing = false, authenticating = false;
const strictBox = document.querySelector("#require-scoped");
const preferences = {single:false,compare:false,authenticate:false};
const mode = () => comparing ? "compare" : authenticating ? "authenticate" : "single";
function keyStatus() {
  const selected = keyInput.files.length > 0;
  document.querySelector("#reset-key").hidden = !selected;
  document.querySelector("#key-status").textContent = selected ? "key selected" : authenticating || strictBox.checked ? "required" : "optional";
}
function setMode() {
  clear();
  preferences[mode()] = strictBox.checked;
  comparing = location.hash === "#compare";
  authenticating = location.hash === "#authenticate";
  strictBox.checked = preferences[mode()];
  for (const id of Object.keys(preferences)) {
    const link = document.getElementById(id+"-mode");
    if (id === mode()) link.setAttribute("aria-current","page");
    else link.removeAttribute("aria-current");
    document.getElementById(id+"-info").hidden = id !== mode();
  }
  document.querySelector("#auth-guide").hidden = !authenticating;
  document.querySelector("#key-help").hidden = authenticating;
  document.querySelector("#issuer").open = authenticating || strictBox.checked || !!keyInput.files.length;
  document.querySelector("#second-panel").hidden = !comparing;
  document.querySelector("#first-heading").textContent = comparing ? "First paper" : "Paper and certificate";
  document.querySelector("#submit-task").textContent = comparing ? "Compare allocations" : authenticating ? "Authenticate issuer" : "Verify certificate";
  document.querySelector("#info-title").textContent = comparing ? "How overlap is counted" : authenticating ? "What a match means" : "What gets checked";
  keyStatus();
}
setMode();
window.addEventListener("hashchange",setMode);
strictBox.onchange = () => {
  if (strictBox.checked) document.querySelector("#issuer").open = true;
  keyStatus();
};
keyInput.onchange = () => {keyStatus(); clear();};
document.querySelector("#reset-key").onclick = () => {keyInput.value=""; keyInput.onchange();};

function directURL(input,id) {
  let url;
  try { url = new URL(input); } catch { throw Error("Enter a complete HTTPS link for the "+sources.get(id).label+"."); }
  if (url.protocol !== "https:" || url.username || url.password) throw Error("Use a public HTTPS link without login credentials.");
  const parts = url.pathname.split("/");
  if (url.hostname === "github.com" && parts[3] === "blob" && parts.length >= 6) {
    url = new URL("https://raw.githubusercontent.com/"+[parts[1],parts[2],...parts.slice(4)].join("/"));
  } else if ((id === "certificate" || id === "second-cert") && url.hostname === "gist.github.com" && /^\/[\w-]+\/[a-f0-9]+(?:\/[a-f0-9]+)?\/?$/.test(url.pathname)) {
    url = new URL("https://gist.githubusercontent.com/"+parts[1]+"/"+parts[2]+"/raw/"+(parts[3] ? parts[3]+"/" : "")+"certificate.json");
  }
  return url;
}
async function read(id,signal) {
  const {label,file,url} = sources.get(id);
  if (id.endsWith("pdf") && (file.disabled ? !url.value.trim() : !file.files.length)) return null;
  const max = 64*1024*1024;
  if (!file.disabled) {
    const selected = file.files[0];
    if (!selected) throw Error("Choose a "+label+" file or paste its link.");
    if (!id.endsWith("pdf")) return selected;
    if (selected.size > max) throw Error(label+" exceeds the 64 MiB limit.");
    return selected.arrayBuffer();
  }
  const target = directURL(url.value.trim(),id);
  const message = "Could not download the "+label+". Use a direct link that allows browser access, or download the file and choose File.";
  let response;
  try { response = await fetch(target,{credentials:"omit",referrerPolicy:"no-referrer",signal}); }
  catch { throw Error(message); }
  if (!response.ok || !response.body) throw Error(message);
  const reader = response.body.getReader(), chunks = [];
  let size = 0;
  for (;;) {
    const {value,done} = await reader.read();
    if (done) break;
    size += value.length;
    if (size > max) { await reader.cancel(); throw Error(label+" exceeds the 64 MiB link limit. Download it and select File."); }
    chunks.push(value);
  }
  return new Blob(chunks).arrayBuffer();
}
function status(title,error=false) {
  result.replaceChildren();
  result.hidden = false;
  result.classList.toggle("error",error);
  const heading = document.createElement("h2");
  heading.textContent = title;
  result.append(heading);
}
function explain(message) {
  const p = document.createElement("p"); p.textContent = message; result.append(p);
}
function duration(ms) {
  const s = ms/1000, h = Math.floor(s/3600), m = Math.floor(s%3600/60);
  return [h ? h+" h" : "",m ? m+" min" : "",(s%60 || !h && !m) ? Number((s%60).toFixed(3))+" s" : ""].filter(Boolean).join(" ");
}
function authenticateLink() {
  const link = document.createElement("a");
  link.href = "#authenticate";
  link.textContent = "Authenticate issuer";
  result.append(link);
}
function show(r) {
  const chained = Boolean(r.history?.links.length);
  if (r.compared) {
    const {conflicts,shared,incomplete} = r.compared;
    if (conflicts) {
      status("Overlapping allocations found",true);
      explain(duration(conflicts*1000)+" of recorded time appears in distinct signed allocations.");
    } else if (incomplete) {
      status("Cannot rule out overlap",true);
      explain("Both certificates passed verification. Some credited time lacks a recording credential or the two histories include different recording identities.");
    } else {
      status("No overlapping allocations found");
      explain("Both certificates passed verification. No second was claimed by distinct allocations under the same recording credential.");
    }
    if (shared) explain("The histories share "+duration(shared*1000)+" from identical signed allocations. Shared history is excluded from the overlap count.");
  } else if (authenticating) status("Issuer key matched and certificate verified");
  else status(chained ? "Certificate and revision history verified" : "Certificate and camera audit verified");
  if (r.keySource === "supplied") {
    explain("The registry ID and signature match the public key you supplied. This authenticates the issuer only if you obtained the key independently.");
  } else if (r.keySource === "project") {
    explain("The signature matches the verifier’s published registry key.");
  } else {
    explain("The signature is valid under the embedded public key. The issuer’s identity has not been independently authenticated.");
    authenticateLink();
  }
  if (r.upgraded) {
    explain("This older certificate passed. Save a copy with the public key included so readers can verify it without a separate key file. The signed evidence and PDF stay unchanged.");
    const link = document.createElement("a");
    downloadURL = URL.createObjectURL(r.upgraded);
    link.href = downloadURL;
    link.download = "certificate.json";
    link.textContent = "Download self-contained certificate";
    result.append(link);
  }
  const dl = document.createElement("dl");
  function row(label,value,mono=false) {
    const dt=document.createElement("dt"),dd=document.createElement("dd");
    dt.textContent=label; dd.textContent=value; if (mono) dd.className="digest"; dl.append(dt,dd);
  }
  const pdfCheck = edition => edition ? edition+" matched." : "No PDF supplied. The document match was not checked.";
  row(r.compared ? "First PDF" : "PDF match",pdfCheck(r.edition));
  if(r.compared) {
    row("Second PDF",pdfCheck(r.compared.edition));
    row("Comparison policy",r.compared.strict ? "Independently pinned recording credentials required." :
      "Compared the disclosed time markers. This check cannot detect reuse across separate recording identities.");
    row("First history",duration(r.history.total*1000));
    row("Second history",duration(r.compared.total*1000));
    row("Second PDF SHA-256",r.compared.hash,true);
    row("Seconds shared through identical signed allocations",String(r.compared.shared));
    row("Seconds claimed by distinct signed allocations",String(r.compared.conflicts));
    row("Second history, seconds with directly checked timestamps",r.compared.scoped+" of "+r.compared.total);
  }
  row("Seconds with private recording minutes",r.privateSeconds+" of "+r.history.total+(r.privateSeconds && r.privateSeconds<r.history.total ? " (mixed evidence across editions or contributors)" : ""));
  row("Seconds with directly checked timestamp evidence in history",r.scopedSeconds+" of "+r.history.total);
  if (r.counts.pairedDevices) {
    const c=r.counts;
    row("Private time audit",c.pairedDirect+" of "+c.pairedSeconds+" seconds covered by directly verified timestamps"+
      (c.pairedDraws?" · "+c.pairedDraws+" positions randomly drawn":" · exhaustive time check"));
    row(c.fullDevices===c.pairedDevices?"Camera selection":"Camera and time selection",c.pairedPuzzles?
      c.pairedPuzzles+" verified delay puzzle"+(c.pairedPuzzles===1?"":"s")+" · all required proofs verified":
      "All eligible windows and seconds checked · no puzzle required");
    if (c.pairedPuzzles) row("Sampling guarantee","For each sampled population, a single fixed draw has at least a 95% chance of detecting errors affecting 1% or more of its entries.");
    row("Overlap coverage","Every credited second has a verified marker. Compare certificates to check for reuse.");
  }
  if(r.sampledTime!=null) row("Current edition time audit","Puzzle verified · "+r.sampledTime+" newly credited seconds sampled");
  if(r.history?.links.length) {
    row("Certified revision history",r.history.revisions+" editions · "+duration(r.history.total*1000)+" total");
    row("Inherited recorded time",duration((r.history.total-r.recorded)*1000));
    const fileNames={gemini:"Gemini Files",openai:"OpenAI Files",claude:"Claude Files"};
    const used=provider=>r.history.links.some(link=>link.files && link.provider===provider);
    if (used("openai")) row("OpenAI Files","OpenAI reported the workspace ready after the prescribed hash setup. Verification relies on that setup succeeding and the same uploads reaching the model.");
    if (used("claude")) row("Claude Files","The hosted tool returned matching hashes. The comparison used the two copies it created. Verification relies on Anthropic preserving those copies.");
    if (used("gemini")) row("Gemini Files","The signed file hashes matched before and after comparison. Verification assumes Google read those same file versions during inference.");
    row("Continuity verified",r.history.links.map((link,i)=>'Edition '+(r.history.revisions-i)+' · '+link.model+(link.files?' via '+fileNames[link.provider]:' inline')+' · '+link.comparisons+' GitHub-witnessed comparison'+(link.comparisons===1?'':'s')).join('; '));
  }
  row(r.history?.links.length ? "Current edition recorded time" : "Registry-attested presence",duration(r.recorded*1000)+(r.team ? " across contributing devices" : ""));
  row(chained ? "Current edition timestamped windows" : "Timestamped camera windows verified",String((r.counts.cameraCheckpoints ?? r.counts.camera)-(r.counts.uncheckedCamera??0)));
  if (r.counts.uncreditedCameraWindowsSkipped) row("Camera proof coverage",
    "Verified checkpoints and timestamps for "+r.counts.uncreditedCameraWindowsSkipped+" zero-credit windows without face proofs.");
  if (r.counts.cameraDrawn) row("Current edition camera audit",r.counts.cameraDrawn+" of "+r.counts.cameraSampledPopulation+" eligible minutes randomly selected across sampled devices · delay puzzles verified");
  if (r.counts.excludedCameraMinutes) row("Excluded camera minutes in this edition",String(r.counts.excludedCameraMinutes)+" · zero credited seconds");
  row("Contributing devices with verified samples",r.auditedDevices+" of "+r.devices);
  row("Estimated engagement",r.active === null ? "No modeled time in this certificate" : duration(r.active)+" across "+duration(r.modeled*1000)+" of modeled presence");
  if (r.counts.camera) row("What the sample proves",r.counts.cameraPolicy==="camera-minute-3-yunet-candidates-v2" ? "Each of three committed candidate lists in every proved window contains a qualifying YuNet face detection. Image capture, candidate extraction and liveness rely on the recorder." : r.counts.cameraPolicy==="camera-minute-3-yunet-output-maps-v1" ? "At least one qualifying face in each of three committed YuNet output maps per proved window. Image-to-map inference and liveness rely on the recorder. The proof does not identify the person." : "The private-pixel classifier ran on the three frames in each disclosed window.");
  const proofs = [];
  if (r.counts.pairedDevices) proofs.push("Verified overlap markers for all "+r.counts.pairedSeconds+" seconds in private audits");
  else if (r.scoped) proofs.push("Timestamp and marker proofs covering "+r.scoped+" seconds");
  if (r.counts.activity) proofs.push(r.counts.activity+" activity proof"+(r.counts.activity===1?"":"s"));
  if (r.counts.mac) row("Activity evidence",r.counts.mac===r.counts.engagement
    ? "Mac input counts committed during recording" : "Mixed recording and legacy activity proofs");
  else if (r.counts.engagement) row("Activity evidence","Legacy activity proof without a recording-time input commitment");
  if (r.counts.engagement) proofs.push(r.counts.engagement+" engagement proof"+(r.counts.engagement===1?"":"s"));
  if (r.counts.camera) proofs.push(r.counts.camera+" camera proof"+(r.counts.camera===1?"":"s"));
  row(chained ? "Current edition zero-knowledge proofs" : "Zero-knowledge proofs",
      proofs.length ? proofs.join(" · ") : "No embedded proofs in this allocation");
  row("Certified PDF SHA-256",r.hash,true);
  row("Registry ID",r.registry,true);
  row("Registry public key",r.issuerKey,true);
  result.append(dl); result.focus();
}
form.addEventListener("submit",async event => {
  event.preventDefault(); clear();
  const current = generation;
  controller = new AbortController();
  status("Reading files…");
  function fail(message) {
    if (current !== generation) return;
    controller.abort(); worker?.terminate(); worker=null;
    status("Verification incomplete",true); explain(message);
    if (!authenticating && message.includes("Authenticate issuer")) authenticateLink();
    result.focus();
  }
  try {
    const custom = keyInput.files[0];
    if (authenticating && !custom) throw Error("Choose the issuer’s public key from an independent source.");
    if (custom?.size > 8192) throw Error("Choose a small registry public key JSON file.");
    let trust = null;
    if (custom) {
      try {
        const key = JSON.parse(await custom.text());
        if (typeof key.registry_id !== "string" || !/^[A-Za-z0-9._-]{1,128}$/.test(key.registry_id) ||
            typeof key.public_key !== "string" || !/^[a-f0-9]{64}$/.test(key.public_key) ||
            Object.keys(key).some(k=>!["registry_id","public_key","scoped_credentials"].includes(k))) throw Error();
        const pins = key.scoped_credentials;
        if (pins !== undefined && (!pins || typeof pins !== "object" || Array.isArray(pins) ||
            Object.entries(pins).some(([k,v])=>!/^[a-f0-9]{64}$/.test(k) || typeof v !== "string" || !/^[a-f0-9]{64}$/.test(v)))) throw Error();
        trust = {registry_id:key.registry_id,public_key:key.public_key,scoped_credentials:key.scoped_credentials};
      } catch { throw Error("The registry key must contain a registry_id and a 32-byte hexadecimal public_key."); }
    }
    const [pdf,certificate] = await Promise.all([read("pdf",controller.signal),read("certificate",controller.signal)]);
    if (current !== generation) return;
    status("Checking the signed evidence…");
    worker = new Worker(new URL("./worker.js?v=compare-070",import.meta.url));
    worker.onmessage = ({data}) => {
      if (current !== generation) return;
      if (data.progress) status(data.progress);
      else if (data.error) fail(data.error);
      else {worker.terminate(); worker=null; show(data.result);}
    };
    worker.onerror = () => fail("The verification engine could not run in this browser. Reload the page or try a current browser.");
    const files = [...document.querySelector("#camera-history").files];
    const histories = files;
    if (current !== generation) return;
    const comparison = comparing ? await Promise.all(["second-pdf","second-cert"].map(id=>read(id,controller.signal))) : [];
    if (current !== generation) return;
    const proofFiles = [...document.querySelector("#proof-folder").files,...(comparing ? document.querySelector("#second-proof-folder").files : [])]
      .filter(f=>/^pp-[0-9a-f]{64}\.blob$/.test(f.name));
    const certSource = sources.get("certificate");
    const manifestURL = certSource.file.disabled ? directURL(certSource.url.value.trim(),"certificate").href : null;
    const secondSource = sources.get("second-cert");
    const secondURL = comparing && secondSource.file.disabled ? directURL(secondSource.url.value.trim(),"second-cert").href : null;
    worker.postMessage({pdf,certificate,trust,authenticate:authenticating,histories,comparison,manifestURL,secondURL,proofFiles,strict:strictBox.checked,exhaustive:document.querySelector("#require-exhaustive").checked},
      [pdf,certificate,...histories,...comparison].filter(x=>x instanceof ArrayBuffer));
  } catch (err) {fail(err.message);}
});
