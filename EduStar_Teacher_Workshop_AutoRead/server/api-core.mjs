import {readPrivacy} from './privacy.mjs';
import {randomUUID,randomBytes,timingSafeEqual} from 'node:crypto';
import {hashToken,randomSecret,passwordHash,passwordOK,cookieToken,sessionCookie,sameOrigin} from './auth.mjs';
const fail=(message,status=400)=>{throw Object.assign(new Error(message),{status});};
const str=(v,n=200)=>{if(typeof v!=='string'||!v.trim()||v.trim().length>n)fail('입력 내용을 확인해 주세요.');return v.trim();};
function className(value) {
 const name=typeof value==='string'?value.trim():'';
 if(!name || name.length>60)fail('학급 이름을 1~60자로 입력해 주세요.');
 return name;
}
function newPassword(value, role) {
 if (role === 'teacher') {
  if (typeof value !== 'string' || !/^[0-9]{6}$/.test(value)) fail('교사 비밀번호는 숫자 6자리로 입력해 주세요.');
  return value;
 }
 const password = str(value, 128);
 if (password.length < 12) fail('새 비밀번호는 12자 이상으로 설정하세요.');
 return password;
}
const integer=(v,min,max)=>{if(!Number.isInteger(v)||v<min||v>max)fail('횟수 범위를 확인해 주세요.');return v;};
const uuid=v=>{if(typeof v!=='string'||!/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i.test(v))fail('잘못된 항목입니다.');return v;};
const decks=['all','flow','battle','person','term','demo','custom'];
const secureReq=r=>new URL(r.url).protocol==='https:';
const response=(data,status=200,cookie,headers={})=>Response.json(data,{status,headers:{'Cache-Control':'no-store','X-Content-Type-Options':'nosniff',...(cookie?{'Set-Cookie':cookie}:{}),...headers}});
export function createHandler(db,setupKey,privacyConfig=null,registrationOpen=true){
 const privacy=readPrivacy(privacyConfig);
 const requirePrivacy=()=>{if(!privacy)fail('학생 개인정보 안내가 아직 설정되지 않았습니다. 담당 교사에게 문의하세요.',503);return privacy;};
 const consentOK=u=>!!privacy&&u.consent_version===privacy.version&&!!u.consent_at;
 const q=(sql,args=[])=>db.query(sql,args);const one=async(sql,args)=> (await q(sql,args)).rows[0];
 async function rate(key,max=12,seconds=300){
  const bucket=Math.floor(Date.now()/1000/seconds);
  const r=await one('INSERT INTO es_rate(key,bucket,hits) VALUES($1,$2,1) ON CONFLICT(key) DO UPDATE SET hits=CASE WHEN es_rate.bucket=EXCLUDED.bucket THEN es_rate.hits+1 ELSE 1 END,bucket=EXCLUDED.bucket RETURNING hits',[hashToken(key),bucket]);
  if(r.hits>max){
   const resetAt=(bucket+1)*seconds*1000;
   const clock=new Date(resetAt).toLocaleTimeString('ko-KR',{timeZone:'Asia/Seoul',hour:'2-digit',minute:'2-digit',hourCycle:'h23'});
   const message=key.startsWith('register:')?'교사 계정 만들기 요청 한도에 도달했습니다.':'요청 한도에 도달했습니다.';
   throw Object.assign(new Error(message+' 한국 시간 '+clock+'부터 다시 시도해 주세요.'),{status:429,resetAt});
  }
 }
 async function owned(u,id){if(u.role!=='teacher')fail('교사 권한이 필요합니다.',403);const c=await one('SELECT * FROM es_classes WHERE id=$1 AND owner=$2',[uuid(id),u.id]);if(!c)fail('접근 권한이 없습니다.',403);return c;}
 async function session(u,r){const token=randomBytes(32).toString('base64url');await q('DELETE FROM es_sessions WHERE expires<now()');await q('INSERT INTO es_sessions(token,user_id,expires) VALUES($1,$2,now()+interval \'7 days\')',[hashToken(token),u.id]);return response({ok:true},200,sessionCookie(token,secureReq(r)));}
 async function safeUser(u){
  let label=u.label;
  if(u.role==='teacher'){
   label=u.login.slice(2);
   // Some older accounts could have identical login and password values.
   if((/^[0-9]{6}$/.test(label)||label.length>=12)&&await passwordOK(label,u.pass))label='';
  }
  return {id:u.id,role:u.role,label,class_id:u.class_id};
 }
 return async(req,context={})=>{try{
  if(req.method!=='POST')return response({error:'POST만 지원합니다.'},405);
  if(!sameOrigin(req))return response({error:'잘못된 요청 출처입니다.'},403);
  if(Number(req.headers.get('content-length')||0)>65536)fail('요청이 너무 큽니다.',413);
  const raw=await req.text();if(raw.length>65536)fail('요청이 너무 큽니다.',413);let b;try{b=JSON.parse(raw)}catch{fail('잘못된 요청입니다.');}if(!b||typeof b!=='object')fail('잘못된 요청입니다.');
  const a=b.action,ip=context.ip||'local';
  if(a==='privacyPolicy')return response({policy:requirePrivacy()});
  if(a==='teacherRegister'){
   if(!registrationOpen)fail('신규 교사 가입이 닫혀 있습니다.',403);if(typeof setupKey!=='string'||!/^\d{6}$/.test(setupKey))fail('교사 가입 키를 숫자 6자리로 설정하세요.',503);
   const login=typeof b.login==='string'?b.login.trim().toLowerCase():'';
   if(!/^[a-z0-9_.-]{4,40}$/.test(login))fail('교사 아이디는 영문·숫자 또는 기호(_, ., -)로 4~40자를 입력해 주세요.');
   const pw=newPassword(b.password,'teacher');
   if(login===pw)fail('교사 아이디와 비밀번호는 서로 다르게 입력해 주세요.');
   const provided=b.setupKey;
   if(typeof provided!=='string'||!/^\d{6}$/.test(provided))fail('교사 가입 키는 숫자 6자리입니다.',403);
   await rate('register:'+ip,5,1800);
   await rate('register:global',20,1800);
   if(!timingSafeEqual(Buffer.from(hashToken(provided)),Buffer.from(hashToken(setupKey))))fail('교사 가입 키가 올바르지 않습니다. 관리자가 제공한 가입 키를 확인해 주세요.',403);
   const u={id:randomUUID()};await q('INSERT INTO es_users(id,role,login,pass,label) VALUES($1,\'teacher\',$2,$3,$4)',[u.id,'t:'+login,await passwordHash(pw),'교사']);return session(u,req);
  }
  if(a==='login'){
   const role=b.role==='teacher'?'teacher':'student';const login=role==='teacher'?'t:'+str(b.login,40).toLowerCase():'s:'+str(b.code,20).toUpperCase()+':'+str(b.login,30).toLowerCase();
   await rate('login-ip:'+ip,60);await rate('login-user:'+login,12);
   const u=await one('SELECT * FROM es_users WHERE login=$1 AND role=$2',[login,role]);if(!u||!await passwordOK(str(b.password,128),u.pass))fail('로그인 정보가 맞지 않습니다.',401);
   if(role==='student'){
    const policy=requirePrivacy();
    if(!consentOK(u)){
     if(b.consentVersion!==policy.version||b.consent!==true||b.age14!==true||(policy.transferConsent&&b.transferConsent!==true))return response({consentRequired:true,policy});
     await q(`WITH accepted AS (INSERT INTO es_student_consents(student_id,policy_version,policy_snapshot,age_14_plus,transfer_accepted) VALUES($1,$2,$3,true,$4) ON CONFLICT(student_id,policy_version) DO UPDATE SET accepted_at=now(),policy_snapshot=EXCLUDED.policy_snapshot,transfer_accepted=EXCLUDED.transfer_accepted RETURNING accepted_at) UPDATE es_users SET consent_version=$2,consent_at=accepted.accepted_at FROM accepted WHERE id=$1`,[u.id,policy.version,JSON.stringify(policy),policy.transferConsent&&b.transferConsent===true]);
    }
   }return session(u,req);
  }
  const token=cookieToken(req);const u=token&&await one('SELECT u.* FROM es_sessions s JOIN es_users u ON u.id=s.user_id WHERE s.token=$1 AND s.expires>now()',[hashToken(token)]);
  if(a==='logout'){if(token)await q('DELETE FROM es_sessions WHERE token=$1',[hashToken(token)]);return response({ok:true},200,sessionCookie('',secureReq(req)));}
  if(a==='me')return response({user:u&&(u.role!=='student'||consentOK(u))?await safeUser(u):null});
  if(!u)fail('로그인이 필요합니다.',401);
  if(a==='withdrawConsent'){if(u.role!=='student')fail('학생 권한이 필요합니다.',403);await rate('withdraw:'+u.id,5,1800);if(!await passwordOK(str(b.password,128),u.pass))fail('비밀번호가 맞지 않습니다.',403);await q('DELETE FROM es_users WHERE id=$1 AND role=\'student\'',[u.id]);return response({ok:true},200,sessionCookie('',secureReq(req)));}
  if(u.role==='student'&&!consentOK(u))fail('개인정보 안내가 변경되었습니다. 다시 로그인해 동의해 주세요.',403);
  if(a==='password'){
   const old=str(b.old,128);
   await rate('password:'+u.id,8);
   if(!await passwordOK(old,u.pass))fail('현재 비밀번호가 맞지 않습니다.',403);
   const pw=newPassword(b.password,u.role);
   if(u.role==='teacher'&&u.login==='t:'+pw)fail('교사 아이디와 비밀번호는 서로 다르게 입력해 주세요.');
   await q('UPDATE es_users SET pass=$2 WHERE id=$1',[u.id,await passwordHash(pw)]);
   await q('DELETE FROM es_sessions WHERE user_id=$1',[u.id]);
   return session(u,req);
  }
  if(a==='classes'){if(u.role!=='teacher')fail('교사 권한이 필요합니다.',403);return response({classes:(await q('SELECT * FROM es_classes WHERE owner=$1 ORDER BY name',[u.id])).rows});}
  if(a==='createClass'){
   if(u.role!=='teacher')fail('교사 권한이 필요합니다.',403);
   const name=className(b.name),id=b.requestId===undefined?randomUUID():uuid(b.requestId);
   await rate('class:'+u.id,15,3600);
   const code=randomBytes(5).toString('hex').toUpperCase();
   const created=await one(`WITH created AS (
     INSERT INTO es_classes(id,owner,name,code) VALUES($1,$2,$3,$4)
     ON CONFLICT(id) DO NOTHING RETURNING id,name,code
    ), assignment AS (
     INSERT INTO es_assignments(id,class_id,title,target)
     SELECT $5,id,'임진왜란 시험 대비 복습',20 FROM created
    ) SELECT id,name,code FROM created`,[id,u.id,name,code,randomUUID()]);
   if(created)return response(created);
   const existing=await one('SELECT id,name,code FROM es_classes WHERE id=$1 AND owner=$2',[id,u.id]);
   if(existing&&existing.name===name)return response(existing);
   fail('학급 목록을 새로고침하고 다시 시도해 주세요.',409);
  }
  if(a==='renameClass'){
   if(u.role!=='teacher')fail('교사 권한이 필요합니다.',403);
   const renamed=await one('UPDATE es_classes SET name=$3 WHERE id=$1 AND owner=$2 RETURNING id,name,code',[uuid(b.classId),u.id,className(b.name)]);
   if(!renamed)fail('이 학급을 변경할 권한이 없습니다.',403);
   return response(renamed);
  }
  if(['teacherData','addStudent','resetStudent','deleteStudent','notice','assignment','feedback','answer','addCard','editCard','deleteCard'].includes(a)){
   const c=await owned(u,b.classId);
   if(a==='teacherData'){
    const assignments=(await q('SELECT * FROM es_assignments WHERE class_id=$1 ORDER BY created_at DESC LIMIT 100',[c.id])).rows;
    const selected=b.assignmentId?assignments.find(x=>x.id===b.assignmentId):assignments.find(x=>x.active);if(b.assignmentId&&!selected)fail('과제를 찾을 수 없습니다.',404);
    const students=(await q(`SELECT u.id,u.label,u.consent_at,u.consent_version,split_part(u.login,':',3) AS number,s.swipes,s.viewed,s.completed,s.submitted_at,s.feedback,s.praised,s.views FROM es_users u LEFT JOIN es_submissions s ON s.student_id=u.id AND s.assignment_id=$2 WHERE u.class_id=$1 AND u.role='student' ORDER BY u.label`,[c.id,selected?.id||null])).rows;
    const questions=(await q('SELECT q.*,u.label FROM es_questions q JOIN es_users u ON u.id=q.student_id WHERE q.class_id=$1 ORDER BY q.answer IS NOT NULL,q.created_at DESC LIMIT 200',[c.id])).rows;
    const cards=(await q('SELECT * FROM es_cards WHERE class_id=$1 ORDER BY created_at',[c.id])).rows;return response({class:c,assignments,selected,students,questions,cards,privacyVersion:privacy?.version||null});
   }
   if(a==='addStudent'){requirePrivacy();const number=str(b.number,30).toLowerCase();if(!/^[a-z0-9_-]{1,30}$/.test(number))fail('학생 번호는 영문·숫자·하이픈만 사용하세요.');const pw=randomSecret();await q('INSERT INTO es_users(id,role,login,pass,label,class_id) VALUES($1,\'student\',$2,$3,$4,$5)',[randomUUID(),`s:${c.code}:${number}`,await passwordHash(pw),number,c.id]);return response({password:pw,number,code:c.code});}
   if(a==='resetStudent'||a==='deleteStudent'){const student=await one('SELECT id FROM es_users WHERE id=$1 AND class_id=$2 AND role=\'student\'',[uuid(b.studentId),c.id]);if(!student)fail('학생을 찾을 수 없습니다.',404);if(a==='deleteStudent'){await q('DELETE FROM es_users WHERE id=$1',[student.id]);return response({ok:true});}const pw=randomSecret();await q('UPDATE es_users SET pass=$2 WHERE id=$1',[student.id,await passwordHash(pw)]);await q('DELETE FROM es_sessions WHERE user_id=$1',[student.id]);return response({password:pw});}
   if(a==='notice'){
    const body=str(b.text,2000);
    await q('UPDATE es_classes SET notice=$2, notice_revision=notice_revision+1 WHERE id=$1 AND notice IS DISTINCT FROM $2',[c.id,body]);
    return response({ok:true});
   }
   if(a==='assignment'){const title=str(b.title,100),target=integer(b.target,1,500),deck=b.deck;if(!decks.includes(deck))fail('학습 주제를 선택하세요.');let due=null;if(b.due){due=new Date(b.due);if(!Number.isFinite(+due))fail('제출 기한을 확인하세요.');}if(deck==='custom'&&!(await one('SELECT id FROM es_cards WHERE class_id=$1 LIMIT 1',[c.id])))fail('먼저 학급 카드를 추가하세요.');const client=await db.connect();try{await client.query('BEGIN');await client.query('SELECT id FROM es_classes WHERE id=$1 FOR UPDATE',[c.id]);await client.query('UPDATE es_assignments SET active=false WHERE class_id=$1 AND active',[c.id]);await client.query('INSERT INTO es_assignments(id,class_id,title,target,due,deck) VALUES($1,$2,$3,$4,$5,$6)',[randomUUID(),c.id,title,target,due,deck]);await client.query('COMMIT');}catch(e){await client.query('ROLLBACK');throw e;}finally{client.release();}return response({ok:true});}
   if(a==='feedback'){const r=await q('UPDATE es_submissions s SET feedback=$4,praised=$5 FROM es_assignments a WHERE s.assignment_id=a.id AND a.class_id=$1 AND s.assignment_id=$2 AND s.student_id=$3',[c.id,uuid(b.assignmentId),uuid(b.studentId),typeof b.text==='string'&&b.text.length<=1000?b.text:'',b.praised===true]);if(!r.rowCount)fail('제출 기록이 없습니다.',404);return response({ok:true});}
   if(a==='answer'){const r=await q('UPDATE es_questions SET answer=$3,answered_at=now() WHERE id=$1 AND class_id=$2',[uuid(b.questionId),c.id,str(b.text,2000)]);if(!r.rowCount)fail('질문을 찾을 수 없습니다.',404);return response({ok:true});}
   if(a==='addCard'){await q('INSERT INTO es_cards(id,class_id,title,period,description) VALUES($1,$2,$3,$4,$5)',[randomUUID(),c.id,str(b.title,60),str(b.period,40),str(b.description,400)]);return response({ok:true});}
   if(a==='editCard'){const r=await q('UPDATE es_cards SET title=$3,period=$4,description=$5 WHERE id=$1 AND class_id=$2',[uuid(b.cardId),c.id,str(b.title,60),str(b.period,40),str(b.description,400)]);if(!r.rowCount)fail('카드가 없습니다.',404);return response({ok:true});}
   if(a==='deleteCard'){await q('DELETE FROM es_cards WHERE id=$1 AND class_id=$2',[uuid(b.cardId),c.id]);return response({ok:true});}
  }
  if(u.role!=='student')fail('학생 권한이 필요합니다.',403);
  if(a==='classNotice'){
   const c=await one('SELECT id,name,notice,notice_revision FROM es_classes WHERE id=$1',[u.class_id]);
   return response({class:c});
  }
  if(a==='studentData'){const c=await one('SELECT id,name,notice,notice_revision FROM es_classes WHERE id=$1',[u.class_id]);const assignments=(await q('SELECT a.*,s.swipes,s.viewed,s.submitted_at,s.feedback,s.praised FROM es_assignments a LEFT JOIN es_submissions s ON s.assignment_id=a.id AND s.student_id=$2 WHERE a.class_id=$1 ORDER BY a.created_at DESC LIMIT 100',[u.class_id,u.id])).rows;const questions=(await q('SELECT * FROM es_questions WHERE student_id=$1 AND class_id=$2 ORDER BY created_at DESC LIMIT 200',[u.id,u.class_id])).rows;const cards=(await q('SELECT * FROM es_cards WHERE class_id=$1 ORDER BY created_at',[u.class_id])).rows;return response({class:c,assignments,questions,cards});}
  if(a==='submit'){const as=await one('SELECT * FROM es_assignments WHERE id=$1 AND class_id=$2 AND active',[uuid(b.assignmentId),u.class_id]);if(!as)fail('현재 과제가 아닙니다. 새로고침하세요.',409);const swipes=integer(b.swipes,0,100000),completed=integer(b.completed,0,100000);if(swipes<as.target)fail('목표 횟수를 먼저 달성하세요.');if(!b.views||typeof b.views!=='object'||Array.isArray(b.views)||Object.keys(b.views).length>500)fail('열람 기록을 확인하세요.');const views={};for(const [id,n] of Object.entries(b.views)){if(!/^[a-z0-9_-]{1,60}$/i.test(id))fail('잘못된 카드 기록입니다.');views[id]=integer(n,1,100000);}const viewed=Object.keys(views).length;if(viewed<1)fail('학습 기록이 없습니다.');const r=await q('INSERT INTO es_submissions(assignment_id,student_id,swipes,viewed,views,completed) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(assignment_id,student_id) DO NOTHING RETURNING submitted_at',[as.id,u.id,swipes,viewed,JSON.stringify(views),completed]);return response({ok:true,duplicate:!r.rowCount,late:!!as.due&&Date.now()>+new Date(as.due)});}
  if(a==='question'){await rate('question:'+u.id,20,3600);await q('INSERT INTO es_questions(id,class_id,student_id,question) VALUES($1,$2,$3,$4)',[randomUUID(),u.class_id,u.id,str(b.text,2000)]);return response({ok:true});}
  fail('지원하지 않는 기능입니다.',404);
 }catch(e){
  if(e.status===429&&e.resetAt){
   const retryAfter=Math.max(0,Math.ceil((e.resetAt-Date.now())/1000));
   return response({error:e.message},429,undefined,{'Retry-After':String(retryAfter)});
  }
  if(e.status)return response({error:e.message},e.status);
  if(e.code==='23505')return response({error:'이미 사용 중인 아이디 또는 번호입니다.'},409);
  console.error('EduStar API error',e.code||e.name);return response({error:'서버 오류입니다. 연결 상태를 확인해 다시 시도하세요.'},503);
 }};
}
