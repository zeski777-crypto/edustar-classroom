import {getConnectionString} from '@netlify/database';
import pg from 'pg';
import {createHandler} from '../../server/api-core.mjs';
let pool;
export default async (req,context)=>{
  try {pool ||= new pg.Pool({connectionString:getConnectionString(),max:3,idleTimeoutMillis:10000});return await createHandler(pool,process.env.EDUSTAR_TEACHER_SETUP_KEY,process.env.EDUSTAR_PRIVACY_POLICY_JSON,process.env.EDUSTAR_TEACHER_REGISTRATION_OPEN!=='false')(req,context);}
  catch(e){console.error('EduStar database error',e.code||e.name);return Response.json({error:'서버 설정 또는 연결을 확인해 주세요.'},{status:503,headers:{'Cache-Control':'no-store'}});}
};
