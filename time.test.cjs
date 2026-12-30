const test=require('node:test'),assert=require('node:assert/strict');
const {sessions}=require('./sessions');
test('Session lifetime and revocation using a controlled clock',()=>{
 let time=0;
 const store=sessions(()=>time), user={id:12};
 const a=store.create(user);
 assert.match(a,/^[a-f0-9]{64}$/);
 assert.equal(store.lookup(a),user);
 store.revoke(a);assert.equal(store.lookup(a),undefined);
 const b=store.create(user);time+=1800000;
 assert.equal(store.lookup(b),undefined);
 const c=store.create(user);
 for(let i=1;i<32;i++){time+=900000;assert.equal(store.lookup(c),user)}
 time+=900000;assert.equal(store.lookup(c),undefined);
});
