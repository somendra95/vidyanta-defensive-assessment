'use strict';
const {randomBytes,scryptSync,scrypt,timingSafeEqual}=require('node:crypto');
const derive=require('node:util').promisify(scrypt);
const cost={N:16384,r:8,p:5};
exports.accounts=users=>{
 const secrets=new Map();
 const records=users.map(({id,name,email,phone,role,password})=>{
  const salt=randomBytes(16);
  secrets.set(id,{salt,hash:scryptSync(password,salt,32,cost)});
  return {id,name,email,phone,role};
 });
 if(!records.length) throw Error('Provide synthetic users');
 async function authenticate(email,password){
  const user=records.find(x=>x.email===email);
  const {salt,hash}=secrets.get((user||records[0]).id);
  const ok=timingSafeEqual(hash,await derive(password,salt,32,cost));
  return ok?user:undefined;
 }
 return {records,authenticate};
};
exports.cookie={httpOnly:true,sameSite:'strict',path:'/',maxAge:8*3600000};
exports.sessions=(clock=Date.now)=>{
 const table=new Map();
 const expire=()=>{for(const [k,s] of table)
 if(clock()-s.last>=1800000 || clock()-s.start>=28800000)table.delete(k)};
 return {
 create(user){expire();const key=randomBytes(32).toString('hex');
 table.set(key,{user,last:clock(),start:clock()});return key},
 lookup(key){expire();const s=table.get(key);if(s)s.last=clock();return s?.user},
 revoke(key){table.delete(key)}
 };
};
