// The Mac profile uses the authenticated checkpoint order, including missing readings.
export const macModel = "swell-macos-hid-1-30s-5pct-v2";
export const macPolicy = "utc-second-sha256-rfc3161-mac-activity-v3";

export function macPlan(body) {
  const anchors=[], runs=[];
  const fail=()=>{throw Error("Activity schedule differs from timestamped intervals.");};
  let offset=0, previous=null;
  const hidden=["private-calendar-mac-v1","private-calendar-paired-mac-v2","private-calendar-full-mac-v3"].includes(body.scoped_time?.policy);
  if((!hidden && body.scoped_time?.policy!==macPolicy) || body.engagement?.model!==macModel) fail();
  for (const [index,batch] of body.scoped_time.checkpoints.entries()) {
    const minute=hidden?index:batch.minute;
    const start=offset;
    for (const item of batch.activity) {
      if (!Array.isArray(item) || item.length!==3) fail();
      let [duration,mode,anchor]=item;
      if (mode===3 && duration===1 && anchor===null) {
        offset++;
        previous=null;
        continue;
      }
      if (!Number.isInteger(duration) || duration<1 || duration>30 || ![0,1,2].includes(mode) ||
          typeof anchor!=="string" || !/^[0-9a-f]{64}$/.test(anchor)) fail();
      if (mode===0 && (previous===null || minute>previous+1)) mode=2;
      runs.push([offset,duration,mode]);
      anchors.push(anchor);
      offset+=duration;
      previous=minute;
    }
    if (offset-start!==batch.count) fail();
  }
  if (offset!==body.credited_seconds || JSON.stringify(runs)!==JSON.stringify(body.engagement.runs)) fail();
  return anchors;
}

export function appendMacInputs(values,runs,anchors,i,stop) {
  for(let j=i;j<i+16;j++) values.push(j<stop ? runs[j][1] : 0);
  for(let j=i;j<i+16;j++) {
    if(j<stop) values.push(...anchors[j].match(/.{16}/g).map(s=>BigInt("0x"+s)));
    else values.push(0n,0n,0n,0n);
  }
  values.push(runs[stop]?.[2]===0 ? runs[stop][1] : 0);
}
