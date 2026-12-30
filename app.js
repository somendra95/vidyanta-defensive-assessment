'use strict';
const express=require('express');
const {accounts,cookie,sessions}=require('./sessions');
const {auditLogger,requestContext}=require('./audit.cjs');
const origin='http://127.0.0.1:4871';
const esc=s=>String(s).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;');
const valid=(s,n)=>typeof s==='string' && s.trim().length>0 && s.length<=n;
const files=new Map([['timetable-dec.txt','Monday 10:00 Data Structures, room 204 (fictional)'],['exam-rules.txt','Bring your student card. Fictional exercise.']]);
const notice=n=>'<article><h2><a href="/notices/'+Number(n.id)+'">'+esc(n.title)+'</a></h2><p>'+esc(n.body)+'</p></article>';
const csv=s=>'"'+String(s??'').replace(/^([\s]*[=+@-])/,"'$1").replaceAll('"','""')+'"';
function createApp({data,log,clock=Date.now}){
 const {records,authenticate}=accounts(data.users);
 const notes=structuredClone(data.notices), comments=structuredClone(data.comments);
 const auth=sessions(clock), failures=new Map();
 const app=express();
 app.disable('x-powered-by');
 app.use(require('./policy').headers);
 const audit=auditLogger(line=>log?log(JSON.parse(line)):process.stdout.write(line),
 ['POST /login','POST /logout','POST /notices','POST /notices/:id/comments','GET /admin/export','GET /api/users/:id','PATCH /api/profile']);
 app.use((q,r,next)=>{
  const ctx=requestContext(q.socket.remoteAddress);
  q.sid=q.headers.cookie?.match(/(?:^|;\s*)sid=([a-f0-9]{64})(?:;|$)/)?.[1];
  q.actor=auth.lookup(q.sid);
  q.record=(event,status,resourceType,resourceId)=>audit(ctx,{event,status,resourceType,resourceId,
   route:q.method+' '+q.route?.path,role:q.actor?.role,userId:q.actor?.id,outcome:status<400?'success':'failure'});
  if(q.headers.host!=='127.0.0.1:4871' || (q.method!=='GET' &&
   ((q.headers.origin && q.headers.origin!==origin) || (q.headers['sec-fetch-site'] && q.headers['sec-fetch-site']!=='same-origin') ||
   (q.headers.cookie && !q.headers.origin && q.headers['sec-fetch-mode'])))){
   q.record('csrf_failure',403);return r.sendStatus(403);
  }
  next();
 });
 app.use(express.json({limit:'16kb'}),express.urlencoded({extended:false,limit:'16kb'}));
 const allow=(...roles)=>(q,r,next)=>{
  if(q.actor && (!roles.length || roles.includes(q.actor.role)))return next();
  const status=q.actor?403:401;q.record('access_denied',status);r.sendStatus(status);
 };
 function bad(q,r){q.record('input_rejected',400);r.sendStatus(400)}
 app.get('/',(q,r)=>r.send('<h1>Vidyanta Notice Board</h1><a href="/login">Sign in</a>'+notes.map(notice).join('')));
 app.get('/login',(q,r)=>r.send('<form method="post"><label>Email <input type="email" name="email"></label><label>Password <input type="password" name="password"></label><button>Sign in</button></form>'));
 app.post('/login',async(q,r)=>{
  const {email,password}=q.body||{};
  if(!valid(email,254)||!valid(password,256))return bad(q,r);
  const now=clock();
  for(const [k,v] of failures)if(v.until<=now)failures.delete(k);
  const keys=[q.ip,q.ip+'|'+email.toLowerCase()];
  const counts=keys.map(k=>failures.get(k)||{n:0,until:now+900000});
  if(counts[0].n>=60||counts[1].n>=5){q.record('rate_limited',429);return r.sendStatus(429)}
  counts.forEach((v,i)=>{v.n++;failures.set(keys[i],v)});
  const u=await authenticate(email,password);
  if(!u){q.record('login_failure',401);return r.status(401).send('Invalid email or password')}
  failures.delete(keys[1]);counts[0].n--;auth.revoke(q.sid);q.actor=u;
  q.record('login_success',200);r.cookie('sid',auth.create(u),cookie).json({name:u.name});
 });
 app.post('/logout',(q,r)=>{auth.revoke(q.sid);q.record('logout',204);r.clearCookie('sid',{path:'/'}).sendStatus(204)});
 app.get('/api/me',allow(),(q,r)=>r.json(q.actor));
 app.get('/api/users/:id',allow(),(q,r)=>{
  if(String(q.actor.id)!==q.params.id){q.record('access_denied',403);return r.sendStatus(403)}
  r.json(q.actor);
 });
 app.patch('/api/profile',allow(),(q,r)=>{
  const phone=q.body?.phone;
  if(!valid(phone,24)||!/^\+?[0-9 -]+$/.test(phone)||Object.keys(q.body).length!==1)return bad(q,r);
  q.actor.phone=phone;q.record('profile_updated',200,'account',q.actor.id);r.json(q.actor);
 });
 app.get('/search',(q,r)=>{
  const term=q.query.q??'';
  if(typeof term!=='string'||term.length>100)return bad(q,r);
  r.send('<h1>Search results for '+esc(term)+'</h1>'+notes.filter(n=>n.title.toLowerCase().includes(term.toLowerCase())).map(notice).join(''));
 });
 const find=q=>notes.find(n=>String(n.id)===q.params.id);
 app.get('/notices/:id',(q,r)=>{
  const n=find(q);if(!n)return r.sendStatus(404);
  r.send(notice(n)+comments.filter(c=>c.noticeId===n.id).map(c=>'<p>'+esc(c.text)+'</p>').join('')+
   '<form method="post" action="/notices/'+Number(n.id)+'/comments"><textarea name="text"></textarea><button>Comment</button></form>');
 });
 app.get('/api/notices/:id',(q,r)=>find(q)?r.json(find(q)):r.sendStatus(404));
 app.post('/notices',allow('faculty','admin'),(q,r)=>{
  const {title,body}=q.body||{};
  if(!valid(title,100)||!valid(body,2000))return bad(q,r);
  const id=1+Math.max(0,...notes.map(n=>n.id));
  const n={id,title,body,author:q.actor.id,created:new Date().toISOString()};
  notes.push(n);q.record('notice_created',201,'notice',id);r.status(201).json(n);
 });
 app.post('/notices/:id/comments',allow(),(q,r)=>{
  const n=find(q);if(!n)return r.sendStatus(404);
  const text=q.body?.text;if(!valid(text,2000))return bad(q,r);
  comments.push({noticeId:n.id,text,author:q.actor.id});r.redirect(303,'/notices/'+n.id);
 });
 app.get('/files',(q,r)=>files.has(q.query.name)?r.type('text/plain').send(files.get(q.query.name)):r.sendStatus(404));
 app.get('/go',(q,r)=>{
  const path=q.query.to;
  if(typeof path!=='string'||!/^\/(?:notices\/\d+|login)?$/.test(path))return bad(q,r);
  r.redirect(path);
 });
 app.get('/admin/export',allow('admin'),(q,r)=>{
  q.record('data_export',200);
  r.type('text/csv').send('id,name,email,role,phone\n'+records.map(u=>[u.id,u.name,u.email,u.role,u.phone].map(csv).join(',')).join('\n'));
 });
 app.use((q,r)=>r.sendStatus(404));
 app.use((err,q,r,next)=>{const s=err.status===413?413:err.status===400?400:500;
  q.record(s===500?'application_error':'input_rejected',s);r.sendStatus(s)});
 return app;
}
module.exports={createApp};
if(require.main===module){
 const password=process.env.LAB_PASSWORD;delete process.env.LAB_PASSWORD;
 if(!valid(password,256)||password.length<16)throw Error('Supply a disposable LAB_PASSWORD of 16-256 characters');
 createApp({data:{users:[{id:1,role:'student',email:'sample@example.invalid',password,name:'Sample',phone:''}],
 notices:[{id:1,author:1,title:'Exam timetable',body:'Practice session at 10 AM.'}],comments:[]}}).listen(4871,'127.0.0.1');
}
