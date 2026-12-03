import { randomBytes, scrypt as cb, timingSafeEqual, createHash } from 'node:crypto';
import { promisify } from 'node:util';
const scrypt=promisify(cb);
export const hashToken=s=>createHash('sha256').update(s).digest('hex');
export const randomSecret=()=>randomBytes(18).toString('base64url');
export async function passwordHash(s){const salt=randomBytes(16).toString('hex');return salt+':'+(await scrypt(s,salt,64)).toString('hex');}
export async function passwordOK(s,stored){if(!stored)return false;const [salt,hex]=stored.split(':');if(!salt||!hex||hex.length!==128)return false;return timingSafeEqual(await scrypt(s,salt,64),Buffer.from(hex,'hex'));}
export function cookieToken(req){return req.headers.get('cookie')?.match(/(?:^|;\s*)es_session=([A-Za-z0-9_-]{32,100})(?:;|$)/)?.[1]||'';}
export const sessionCookie=(token,secure=true)=>`es_session=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${token?604800:0}${secure?'; Secure':''}`;
export function sameOrigin(req){const origin=req.headers.get('origin');return origin===new URL(req.url).origin;}
