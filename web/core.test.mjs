import test from "node:test";
import assert from "node:assert/strict";
import {parse,select,summarize,toCsv,sample,time} from "./core.mjs";
test("sample derives actual counts and findings",()=>{const s=summarize(sample());assert.equal(s.total,10);assert.equal(s.failed,6);assert.equal(s.findings.length,4);assert.equal(s.findings[0].count,6);assert.equal(s.buckets.reduce((a,b)=>a+b),10)});
test("threshold and time window change findings",()=>{assert.equal(summarize(sample(),7,15).findings.some(f=>f.type==="authentication_failure_burst"),false);assert.equal(summarize(sample(),5,1).findings.some(f=>f.type==="authentication_failure_burst"),false)});
test("Windows export aliases and UTC",()=>{const e=parse('[{"Id":4624,"TimeCreated":"2026-12-15 01:01:01","ProviderName":"Security","MachineName":"LAB","LevelDisplayName":"Information"}]',"e.json")[0];assert.equal(e.event_id,"4624");assert.equal(e.computer,"LAB");assert.equal(e.ms,Date.parse("2026-12-15T01:01:01Z"))});
test("wrapped XML-derived JSON",()=>{const e=parse('{"Event":{"System":{"EventID":{"#text":4625},"TimeCreated":{"@SystemTime":"2026-12-15T01:00:00Z"},"Provider":{"@Name":"Security"}}}}',"x.json")[0];assert.equal(e.event_id,"4625");assert.equal(e.provider,"Security")});
test("quoted CSV commas, newlines, and escaped quote",()=>{const e=parse('Id,Message\r\n4625,"a,b\n""quoted"""',"e.csv")[0];assert.equal(e.message,'a,b\n"quoted"')});
test("reject malformed inputs",()=>{for(const [v,n] of [['[]','e.json'],['[1]','e.json'],['[{"foo":1}]','e.json'],['Id,Message\n4625,"broken','e.csv'],['Id,Id\n1,2','e.csv']])assert.throws(()=>parse(v,n))});
test("filter results and missing timestamp",()=>{assert.equal(select(sample(),{id:"4625",query:"synthetic",level:"Warning"}).length,6);assert.equal(select(sample(),{since:"2026-10-30T08:25:00Z"}).length,2);assert.equal(time("invalid"),null);assert.throws(()=>select(sample(),{since:"invalid"}))});
test("CSV injection mitigation",()=>{assert.match(toCsv(parse('[{"Id":1,"Message":"=1+1"}]',"e.json")),/"'=1\+1"/)});
test("no events means no fabricated values",()=>{const s=summarize([]);assert.equal(s.total,0);assert.equal(s.first,null);assert.equal(s.findings.length,0);assert.equal(s.buckets.reduce((a,b)=>a+b),0)});

test("invalid calendar dates and times are excluded instead of rolled forward",()=>{for(const s of ["2026-02-29","2026-02-30T03:00:00Z","2026-04-31T00:00:00Z","2026-01-01T24:00:00Z","2026-01-01T12:60:00Z","2026-01-01T12:00:00+05:60"])assert.equal(time(s),null,s);assert.equal(time("2024-02-29T12:00:00+05:30"),Date.parse("2024-02-29T06:30:00Z"));const events=parse('[{"Id":4625,"TimeCreated":"2026-02-30T00:00:00Z"}]',"x.json");assert.equal(summarize(events).missing_time,1);assert.throws(()=>select(events,{since:"2026-02-30"}));});
