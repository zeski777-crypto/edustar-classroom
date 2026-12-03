import {readPrivacy} from '../server/privacy.mjs';import {test} from 'node:test';import assert from 'node:assert/strict';import {passwordHash,passwordOK,cookieToken,sessionCookie,sameOrigin} from '../server/auth.mjs';import {createHandler} from '../server/api-core.mjs';
const policy={controller:'가상 연수 기관',contact:'가상 담당자',retention:'연수 종료 후 삭제',processor:'가상 위탁 안내',transfer:'가상 국외 이전 안내',transferConsent:true},version=readPrivacy(policy).version;
const url='https://edustar.example/.netlify/functions/api',token='A'.repeat(43),id='11111111-1111-4111-8111-111111111111',cid='22222222-2222-4222-8222-222222222222';
const req=(body,origin='https://edustar.example',signed=true)=>new Request(url,{method:'POST',headers:{origin,'Content-Type':'application/json',...(signed?{cookie:'es_session='+token}:{})},body:JSON.stringify(body)});
function fake(role='student',extra=()=>({rows:[],rowCount:0})){const calls=[];return {calls,query:async(sql,args)=>{calls.push([sql,args]);if(sql.startsWith('SELECT u.* FROM es_sessions'))return {rows:[{id,role,label:'Test',class_id:cid,consent_version:version,consent_at:'2026-12-02'}],rowCount:1};return extra(sql,args);}};}
test('salted password hashing and rejection',async()=>{let h=await passwordHash('A strong password!');assert.notEqual(h,await passwordHash('A strong password!'));assert(await passwordOK('A strong password!',h));assert.equal(await passwordOK('wrong',h),false);});
test('session cookie is secure and HttpOnly',()=>{assert.equal(cookieToken(req({action:'me'})),token);assert.match(sessionCookie(token),/HttpOnly; SameSite=Strict.*Secure/);assert(sameOrigin(req({})));});
test('cross-origin request refused before database',async()=>{let db=fake();let r=await createHandler(db,'012345',policy)(req({action:'me'},'https://other.example'));assert.equal(r.status,403);assert.equal(db.calls.length,0);});
test('anonymous request cannot read teacher data',async()=>{let db=fake();let r=await createHandler(db,'012345',policy)(req({action:'teacherData',classId:cid},undefined,false));assert.equal(r.status,401);});
test('student cannot read teacher data or answer questions',async()=>{let db=fake();for(const action of ['teacherData','answer','addStudent','createClass','classes','feedback','notice','assignment'])assert.equal((await createHandler(db,'012345',policy)(req({action,classId:cid}))).status,403);});
test('teacher cannot access another class',async()=>{let db=fake('teacher');let r=await createHandler(db,'012345',policy)(req({action:'teacherData',classId:cid}));assert.equal(r.status,403);assert.match(db.calls[1][0],/owner=\$2/);});
test('student cannot submit other class assignment',async()=>{let db=fake();let r=await createHandler(db,'012345',policy)(req({action:'submit',assignmentId:id,swipes:20,completed:0,views:{hansan:20}}));assert.equal(r.status,409);assert.match(db.calls[1][0],/class_id=\$2/);});
test('submission enforces minimum and idempotency',async()=>{let db=fake('student',(sql)=>sql.startsWith('SELECT * FROM es_assignments')?{rows:[{id,target:20,due:null}]}:sql.startsWith('INSERT INTO es_submissions')?{rows:[],rowCount:0}:{rows:[]});let handler=createHandler(db,'012345',policy);assert.equal((await handler(req({action:'submit',assignmentId:id,swipes:19,completed:0,views:{hansan:20}}))).status,400);let r=await handler(req({action:'submit',assignmentId:id,swipes:20,completed:0,views:{hansan:20}}));assert.equal(r.status,200);assert((await r.json()).duplicate);assert.match(db.calls.at(-1)[0],/ON CONFLICT.*DO NOTHING/);});

function loginDB({agreed=false,hits=1}={}){const calls=[];let pass;return {calls,async query(sql,args){calls.push([sql,args]);if(sql.includes('RETURNING hits'))return {rows:[{hits}]};if(sql.startsWith('SELECT * FROM es_users WHERE login'))return {rows:[{id,role:'student',pass:pass??=await passwordHash('test password 123'),consent_version:agreed?version:null,consent_at:agreed?'2026-12-02':null}]};return {rows:[],rowCount:1};}};}
const loginBody={action:'login',role:'student',code:'ABC',login:'1',password:'test password 123'};
test('first login requires consent, age and separate transfer acceptance; no session issued',async()=>{for(const b of [{},{consent:true,age14:false,consentVersion:version,transferConsent:true},{consent:true,age14:true,consentVersion:version,transferConsent:false},{consent:true,age14:true,consentVersion:'old',transferConsent:true}]){const db=loginDB(),r=await createHandler(db,'012345',policy)(req({...loginBody,...b},undefined,false));assert.equal(r.status,200);assert((await r.json()).consentRequired);assert.equal(r.headers.get('set-cookie'),null);assert(!db.calls.some(([s])=>s.includes('INSERT INTO es_student_consents')));}});
test('valid consent saved before session, including version and policy snapshot',async()=>{const db=loginDB(),r=await createHandler(db,'012345',policy)(req({...loginBody,consent:true,age14:true,consentVersion:version,transferConsent:true},undefined,false));assert.equal(r.status,200);assert(r.headers.get('set-cookie'));const i=db.calls.findIndex(([s])=>s.includes('INSERT INTO es_student_consents'));assert(i>=0);assert.equal(db.calls[i][1][1],version);assert.equal(JSON.parse(db.calls[i][1][2]).controller,policy.controller);assert(i<db.calls.findIndex(([s])=>s.includes('INSERT INTO es_sessions')));});
test('existing consent permits login; changed policy requires new consent',async()=>{for(const p of [policy,{...policy,retention:'변경된 기간'}]){const db=loginDB({agreed:true}),r=await createHandler(db,'012345',p)(req(loginBody,undefined,false));assert.equal(!!r.headers.get('set-cookie'),p===policy);}});
test('missing privacy setup blocks student login',async()=>{const db=loginDB();assert.equal((await createHandler(db,'012345')(req(loginBody,undefined,false))).status,503);});
test('existing student session cannot use protected routes after policy change',async()=>{const db=fake();assert.equal((await createHandler(db,'012345',{...policy,retention:'새 기간'})(req({action:'studentData'}))).status,403);});
test('six-digit key preserves leading zero; wrong, closed and rate limited registration rejected',async()=>{const b={action:'teacherRegister',setupKey:'012345',login:'teach1',password:'045678',label:'Test'};for(const [key,open,hits,code,expected] of [['012345',true,1,'012345',200],['012345',true,1,'12345',403],['123456789',true,1,'123456',503],['012345',false,1,'012345',403],['012345',true,6,'012345',429]]){const db=loginDB({hits}),r=await createHandler(db,key,policy,open)(req({...b,setupKey:code},undefined,false));assert.equal(r.status,expected);}});
test('student may withdraw only with verified password, deleting account',async()=>{const calls=[],pass=await passwordHash('test password 123');const db={async query(sql,args){calls.push([sql,args]);if(sql.startsWith('SELECT u.*'))return {rows:[{id,role:'student',pass}]};if(sql.includes('RETURNING hits'))return {rows:[{hits:1}]};return {rows:[],rowCount:1};}};const handler=createHandler(db,'012345',policy);assert.equal((await handler(req({action:'withdrawConsent',password:'bad'}))).status,403);assert(!calls.some(([s])=>s.startsWith('DELETE FROM es_users')));const r=await handler(req({action:'withdrawConsent',password:'test password 123'}));assert.equal(r.status,200);assert(calls.some(([s])=>s.startsWith('DELETE FROM es_users')));assert.match(r.headers.get('set-cookie'),/Max-Age=0/);});

test('registration requires exactly six digits for the personal teacher password', async () => {
  const form = {action:'teacherRegister', setupKey:'012345', login:'test-teacher', label:'Test'};
  for (const password of ['12345', '1234567', '12ab56', ' 012345', '012345 ', 'long teacher password', 123456]) {
    const db = loginDB();
    const response = await createHandler(db, form.setupKey)(req({...form, password}));
    assert.equal(response.status, 400);
    assert.match((await response.json()).error, /교사 비밀번호.*6자리/);
    assert.ok(!db.calls.some(([sql]) => sql.startsWith('INSERT INTO es_users')));
  }
  const db = loginDB();
  const response = await createHandler(db, form.setupKey)(req({...form, password:'004567'}));
  assert.equal(response.status, 200);
  const [,args] = db.calls.find(([sql]) => sql.startsWith('INSERT INTO es_users'));
  assert.ok(await passwordOK('004567', args[2]));
});

test('changing a teacher password accepts six digits and students keep their own password policy', async () => {
  const old = 'existing password 123';
  const hash = await passwordHash(old);
  for (const [role,password,status] of [
    ['teacher','001234',200], ['teacher','12345',400], ['teacher','1234567',400],
    ['teacher','12345a',400], ['student','001234',400], ['student','another long password',200],
  ]) {
    let updatedHash;
    const db = {async query(sql,args) {
      if (sql.startsWith('SELECT u.* FROM es_sessions')) return {rows:[{id,role,pass:hash,consent_version:version,consent_at:'2026-12-02'}]};
      if (sql.includes('RETURNING hits')) return {rows:[{hits:1}]};
      if (sql.startsWith('UPDATE es_users SET pass')) updatedHash=args[1];
      return {rows:[],rowCount:1};
    }};
    const response = await createHandler(db,'012345',policy)(req({action:'password',old,password}));
    assert.equal(response.status,status);
    if (status===200) assert.ok(await passwordOK(password,updatedHash));
    else assert.equal(updatedHash,undefined);
  }
});

test('incomplete teacher registration never spends a key verification attempt', async () => {
  const form = {action:'teacherRegister',login:'teacher1',label:'Teacher',password:'012345',setupKey:'098765'};
  const db = loginDB();
  const handler = createHandler(db,form.setupKey,policy);
  for (const [field,value] of [['login','x'],['password','12345'],['login',form.password],['setupKey','12a456']]) {
    const res = await handler(req({...form,[field]:value}));
    assert.equal(res.status,field==='setupKey' ? 403 : 400);
  }
  assert.equal(db.calls.length,0);
  assert.equal((await handler(req({...form,setupKey:'456789'}))).status,403);
  assert.equal(db.calls.filter(([sql])=>sql.includes('RETURNING hits')).length,2);
});

test('a registration limit reports the same reset time for repeated attempts in a window', async () => {
  const start = Date.UTC(2026,11,2,0,52,22);
  const db = loginDB({hits:6});
  const form = {action:'teacherRegister',login:'teacher1',label:'Teacher',password:'012345',setupKey:'098765'};
  const handler = createHandler(db,form.setupKey,policy);
  const originalNow = Date.now;
  try {
    for (const offset of [0,80_000]) {
      Date.now = () => start + offset;
      const res = await handler(req(form));
      assert.equal(res.status,429);
      assert.equal(Number(res.headers.get('Retry-After')),458-offset/1000);
      assert.match((await res.json()).error,/한국 시간 10:00/);
    }
  } finally {
    Date.now = originalNow;
  }
});

test('teacher session displays the login ID without exposing a legacy label or password', async () => {
  const pin='091837';
  const pass=await passwordHash(pin);
  for(const [login,expected] of [['t:history_teacher','history_teacher'],['t:006239','006239'],['t:'+pin,'']]){
    const db={query:async()=>({rows:[{id,role:'teacher',login,label:pin,pass,class_id:null}]})};
    const result=await createHandler(db,'012345')(req({action:'me'}));
    const data=await result.json();
    assert.equal(data.user.label,expected);
    assert.ok(!JSON.stringify(data).includes(pin));
    assert.ok(!JSON.stringify(data).includes(pass));
  }
});

test('a teacher can register without a separate label and a legacy label is ignored', async () => {
  const db=loginDB();
  const handler=createHandler(db,'012345',policy);
  for (const extra of [{},{label:'987620'}]) {
    const body={action:'teacherRegister',login:'history1',password:'987620',setupKey:'012345',...extra};
    assert.equal((await handler(req(body))).status,200);
    const [,args]=db.calls.filter(([sql])=>sql.startsWith('INSERT INTO es_users')).at(-1);
    assert.equal(args[3],'교사');
    assert.ok(!args.includes(body.password));
  }
});

test('renaming only targets classes owned by the signed-in teacher', async () => {
  const request=req({action:'renameClass',classId:cid,name:'  한국사 1반  '});
  const db=fake('teacher');
  assert.equal((await createHandler(db,'012345')(request)).status,403);
  const [sql,args]=db.calls.at(-1);
  assert.match(sql,/WHERE id=\$1 AND owner=\$2/);
  assert.deepEqual(args,[cid,id,'한국사 1반']);
  const student=fake('student');
  const result=await createHandler(student,'012345',policy)(req({action:'renameClass',classId:cid,name:'한국사'}));
  assert.equal(result.status,403);
  assert.ok(!student.calls.some(([s])=>s.startsWith('UPDATE es_classes')));
});

test('the student notice feed uses the signed-in student’s class and consent',async()=>{
  const otherClass='33333333-3333-4333-8333-333333333333';
  const db=fake('student',(sql,params)=>{
    assert.match(sql,/notice_revision FROM es_classes WHERE id=\$1/);
    assert.deepEqual(params,[cid]);
    return {rows:[{id:cid,name:'학급',notice:'오늘 공지',notice_revision:'2'}]};
  });
  const call=()=>req({action:'classNotice',classId:otherClass});
  const r=await createHandler(db,'012345',policy)(call());
  assert.equal(r.status,200);
  assert.equal((await r.json()).class.notice_revision,'2');
  assert.equal((await createHandler(fake(),'012345')(call())).status,403);
  assert.equal((await createHandler(fake(),'012345',policy)(req({action:'classNotice'},undefined,false))).status,401);
});

test('a teacher can update only an owned class notice and a new revision requires changed text',async()=>{
  const notOwned=fake('teacher');
  const body={action:'notice',classId:cid,text:'  오늘 공지  '};
  assert.equal((await createHandler(notOwned,'012345',policy)(req(body))).status,403);
  const owned=fake('teacher',(sql)=>({rows:sql.startsWith('SELECT * FROM es_classes')?[{id:cid}]:[]}));
  assert.equal((await createHandler(owned,'012345',policy)(req(body))).status,200);
  const [sql,args]=owned.calls.at(-1);
  assert.match(sql,/notice_revision=notice_revision\+1/);
  assert.match(sql,/notice IS DISTINCT FROM \$2/);
  assert.deepEqual(args,[cid,'오늘 공지']);
});
