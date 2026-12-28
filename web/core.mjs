// Browser implementation of the existing local LogSentry parser and triage rules.
// No network, persistent storage, or automatic collection.
export const MAX_EVENTS=50000;
const aliases={event_id:["eventid","id","eventcode"],timestamp:["timestamp","timecreated","time","date"],provider:["provider","providername","source","sourcename"],level:["level","leveldisplayname","severity","type"],message:["message","description","messagetext"],computer:["computer","computername","machinename","host","hostname"]};
const key=s=>String(s).replace(/[@_ ]/g,"").toLowerCase();
const scalar=v=>v&&typeof v==="object"&&"#text" in v?v["#text"]:v;
const field=v=>v===null||v===undefined?"":typeof v==="object"?JSON.stringify(v):String(v);
export function normalize(raw,index){
 if(!raw||typeof raw!=="object"||Array.isArray(raw))throw Error("Event "+(index+1)+" must be an object");
 const item=raw.Event&&typeof raw.Event==="object"?raw.Event:raw,flat=Object.fromEntries(Object.entries(item).map(([k,v])=>[key(k),scalar(v)])),sys=item.System||{};
 const e={row:index+1};
 for(const [name,keys] of Object.entries(aliases)){const k=keys.find(k=>Object.hasOwn(flat,k));e[name]=k===undefined?"":field(flat[k]);}
 if(!e.event_id)e.event_id=field(scalar(sys.EventID));
 if(!e.timestamp)e.timestamp=field(sys.TimeCreated?.["@SystemTime"]||sys.TimeCreated?.SystemTime);
 if(!e.provider)e.provider=field(sys.Provider?.["@Name"]||sys.Provider?.Name);
 if(!e.computer)e.computer=field(sys.Computer);
 if(!e.level)e.level=field(sys.Level);
 e.event_id=e.event_id.trim();
 e.ms=time(e.timestamp);
 return e;
}
export function time(v){
 const s=String(v||"").trim(),ps=s.match(/^\/Date\((-?\d+)(?:[+-]\d{4})?\)\/$/);
 if(ps){const n=Number(ps[1]);return Number.isFinite(new Date(n).getTime())?n:null}
 const match=s.match(/^(\d{4})-(\d\d)-(\d\d)(?:[T ](\d\d):(\d\d)(?::(\d\d)(?:\.\d+)?)?(?:Z|([+-])(\d\d):?(\d\d))?)?$/i);
 if(!match)return null;
 const [,year,month,day,hour,minute,second,,zoneHour,zoneMinute]=match;
 const y=Number(year),m=Number(month),d=Number(day);
 const leap=y%4===0&&(y%100!==0||y%400===0);
 const days=[31,leap?29:28,31,30,31,30,31,31,30,31,30,31];
 if(m<1||m>12||d<1||d>days[m-1]||Number(hour||0)>23||Number(minute||0)>59||Number(second||0)>59||Number(zoneHour||0)>23||Number(zoneMinute||0)>59)return null;
 const n=Date.parse(/^\d{4}-\d\d-\d\d$/.test(s)?s+"T00:00:00Z":/[zZ]|[+-]\d\d:?\d\d$/.test(s)?s:s.replace(" ","T")+"Z");
 return Number.isFinite(n)?n:null;
}
export function csvRows(text){
 let rows=[],row=[],value="",quoted=false,closed=false;
 function cell(){row.push(value);value="";closed=false}
 function record(){cell();if(row.some(v=>v.trim()!==""))rows.push(row);row=[];if(rows.length>MAX_EVENTS+1)throw Error("Maximum 50,000 events per import")}
 for(let i=0;i<text.length;i++){const c=text[i];if(quoted){if(c==='"'){if(text[i+1]==='"'){value+='"';i++}else{quoted=false;closed=true}}else value+=c;continue}
 if(c===","){cell();continue}if(c==="\r"||c==="\n"){if(c==="\r"&&text[i+1]==="\n")i++;record();continue}
 if(c==='"'){if(value===""&&!closed){quoted=true;continue}throw Error("Unexpected CSV quote in unquoted field")}if(closed)throw Error("Unexpected character after closing CSV quote");value+=c}
 if(quoted)throw Error("Unterminated quoted CSV field");if(value!==""||row.length||closed)record();
 if(rows.length<2)throw Error("CSV needs a header row and at least one event");
 const names=rows.shift().map(x=>x.trim());if(names.some(x=>!x)||new Set(names.map(key)).size!==names.length)throw Error("CSV header names must be unique and non-empty");
 return rows.map((r,i)=>{if(r.length!==names.length)throw Error("CSV record "+(i+2)+" has a different field count");return Object.fromEntries(names.map((n,j)=>[n,r[j]]))});
}
export function parse(text,name){
 text=String(text).replace(/^\uFEFF/,"");if(!text.trim())throw Error("Input is empty");let raw;
 if(/\.csv$/i.test(name))raw=csvRows(text);else{raw=JSON.parse(text);if(raw&&!Array.isArray(raw)&&typeof raw==="object")raw=raw.Events??raw.events??[raw];}
 if(!Array.isArray(raw)||!raw.length)throw Error("Supply a non-empty event array or object");
 if(raw.length>MAX_EVENTS)throw Error("Maximum 50,000 events per import");
 const events=raw.map(normalize);if(!events.some(e=>e.event_id||e.timestamp||e.provider||e.level||e.message||e.computer))throw Error("No recognized Windows event fields found");
 return events;
}
export function select(events,{query="",id="",level="",provider="",since=""}={}){
 const q=query.trim().toLowerCase(),p=provider.trim().toLowerCase(),cutoff=since?time(since):null;
 if(since&&cutoff===null)throw Error("Use an ISO 8601 timestamp");
 return events.filter(e=>(!id||e.event_id===id)&&(!level||e.level===level)&&(!p||e.provider.toLowerCase().includes(p))&&(cutoff===null||e.ms!==null&&e.ms>=cutoff)&&(!q||[e.event_id,e.timestamp,e.provider,e.level,e.message,e.computer].some(v=>v.toLowerCase().includes(q))));
}
export function summarize(events,threshold=5,minutes=15){
 if(!Number.isInteger(threshold)||threshold<1||!Number.isInteger(minutes)||minutes<1)throw Error("Positive integer detection settings required");
 const counts=new Map(),levels=new Map();for(const e of events){const id=e.event_id||"Unknown",level=e.level||"Unknown";counts.set(id,(counts.get(id)||0)+1);levels.set(level,(levels.get(level)||0)+1)}
 const failures=events.filter(e=>e.event_id==="4625"&&e.ms!==null).sort((a,b)=>a.ms-b.ms),findings=[];
 for(let l=0,r=0;l<failures.length;l++){if(r<l)r=l;while(r<failures.length&&failures[r].ms-failures[l].ms<=minutes*60000)r++;if(r-l>=threshold){findings.push({type:"authentication_failure_burst",count:r-l,first_seen:new Date(failures[l].ms).toISOString(),note:"Correlate with account, host and authorized activity. Aggregate events, not proof of a single attack."});break}}
 for(const [id,type,note] of [["4740","account_lockouts","Review the account lockout context."],["1102","audit_log_cleared","Verify whether log clearing was authorized."],["7045","service_installed","Review the service installation context."]])if(counts.get(id))findings.push({type,count:counts.get(id),note});
 const times=events.filter(e=>e.ms!==null).map(e=>e.ms);let first=null,last=null;for(const t of times){if(first===null||t<first)first=t;if(last===null||t>last)last=t}
 const buckets=Array(24).fill(0);if(first!==null){for(const t of times)buckets[Math.min(23,Math.floor((t-first)/Math.max(1,last-first+1)*24))]++}
 return {total:events.length,failed:counts.get("4625")||0,successful:counts.get("4624")||0,lockouts:counts.get("4740")||0,missing_time:events.length-times.length,first,last,buckets,ids:[...counts].sort((a,b)=>b[1]-a[1]),levels:[...levels].sort((a,b)=>b[1]-a[1]),findings,threshold,minutes};
}
export function toCsv(events){
 const names=["event_id","timestamp","level","provider","computer","message"];
 const safe=v=>{let s=field(v);if(/^[\s]*[=+\-@]/.test(s)||/^[\t\r\n]/.test(s))s="'"+s;return '"'+s.replace(/"/g,'""')+'"'};
 return [names.join(","),...events.map(e=>names.map(n=>safe(e[n])).join(","))].join("\r\n");
}
export function sample(){
 const rows=[{EventID:4624,TimeCreated:"2026-10-30T08:15:00Z",Provider:"Microsoft-Windows-Security-Auditing",Level:"Information",Computer:"LAB-WIN11",Message:"Synthetic successful account logon event."}];
 for(let i=0;i<6;i++)rows.push({EventID:4625,TimeCreated:"2026-10-30T08:"+String(16+i).padStart(2,"0")+":00Z",Provider:"Microsoft-Windows-Security-Auditing",Level:"Warning",Computer:"LAB-WIN11",Message:"Synthetic failed logon event "+(i+1)+"."});
 rows.push({EventID:4740,TimeCreated:"2026-10-30T08:23:00Z",Provider:"Microsoft-Windows-Security-Auditing",Level:"Warning",Computer:"LAB-WIN11",Message:"Synthetic account lockout."},{EventID:1102,TimeCreated:"2026-10-30T08:29:00Z",Provider:"Microsoft-Windows-Eventlog",Level:"Warning",Computer:"LAB-WIN11",Message:"Synthetic audit log cleared."},{EventID:7045,TimeCreated:"2026-10-30T08:35:00Z",Provider:"Service Control Manager",Level:"Information",Computer:"LAB-WIN11",Message:"Synthetic service installation."});return rows.map(normalize);
}
