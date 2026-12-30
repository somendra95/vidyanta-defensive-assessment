'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const {requestContext,auditLogger} = require('./audit.cjs');
const route='DELETE /notices/:id';
const denied={event:'access_denied',outcome:'failure',userId:102,role:'student',
  route,resourceType:'notice',resourceId:17,status:403,reason:'role_required'};
function capture(fields,ctx=requestContext('127.0.0.1')) {
  const lines=[];
  auditLogger(s=>lines.push(s),[route],()=>new Date('2026-12-31T06:15:22Z'))(ctx,fields);
  assert.equal(lines.length,1);
  assert.equal(lines[0].split('\n').length,2);
  return lines[0];
}
test('a denied action identifies actor, target and UTC time',()=>{
  const row=JSON.parse(capture(denied));
  for(const [k,v] of Object.entries(denied)) assert.equal(row[k],v);
  assert.equal(row.time,'2026-12-31T06:15:22.000Z');
  assert.equal(row.severity,'warn');
});
test('passwords, hashes, headers, tokens, cookies, bodies and arbitrary fields are excluded',()=>{
  const extras=Object.fromEntries(['password','hash','sessionId','cookie','authorization','token',
  'apiKey','resetLink','body','email','userAgent','stack','headers','secret'].map(k=>[k,'SYNTHETIC_MARKER']));
  const line=capture({...denied,...extras});
  assert.ok(!line.includes('SYNTHETIC_MARKER'));
});
test('unregistered URLs, raw reasons and injected lines never reach output',()=>{
  const row=JSON.parse(capture({...denied,route:'/notices/17?private=sample',reason:'bad\r\nforged',role:'admin\n',userId:'sample'}));
  for(const k of ['route','reason','role','userId']) assert.equal(row[k],null);
});
test('unknown events are rejected without reflecting the input',()=>{
  assert.throws(()=>capture({...denied,event:'unauthorised text'}),{message:'Unknown audit event or outcome'});
});
test('shared loopback address does not merge requests',()=>{
  const a=requestContext('127.0.0.1'), b=requestContext('127.0.0.1');
  assert.notEqual(a.requestId,b.requestId);
  assert.equal(JSON.parse(capture(denied,a)).requestId,a.requestId);
});
test('failed sign-in is anonymous without a verified identity',()=>{
  const row=JSON.parse(capture({event:'login_failure',outcome:'failure',status:401,reason:'invalid_credentials'}));
  assert.equal(row.userId,null);assert.equal(row.role,null);
});
test('startup works without an HTTP context',()=>{
  const row=JSON.parse(capture({event:'service_started',outcome:'success'},{}));
  assert.equal(row.status,null);assert.equal(row.ip,null);
});
test('sensitive account changes are flagged even on success',()=>{
  const row=JSON.parse(capture({...denied,event:'role_changed',route:null,resourceType:'account',reason:null,status:200,outcome:'success'}));
  assert.equal(row.severity,'warn');
});
