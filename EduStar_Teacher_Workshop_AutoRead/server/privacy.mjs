import {createHash} from 'node:crypto';
export function readPrivacy(raw){
 try{const p=typeof raw==='string'?JSON.parse(raw):raw;if(!p||typeof p!=='object')return null;
 const fields=['controller','contact','retention','processor','transfer'];const out={};for(const k of fields){if(typeof p[k]!=='string'||!p[k].trim()||p[k].length>4000)return null;out[k]=p[k].trim();}
 if(typeof p.transferConsent!=='boolean')return null;out.transferConsent=p.transferConsent;
 out.purpose='학급 계정 관리, 학습 과제 제출·확인, 학생 질문 및 담당 교사 답변, 피드백, 보안 유지';
 out.items='학급 코드·학생 번호(계정 식별자), 기존 계정의 표시 이름(있는 경우), 비밀번호 해시, 접속 세션·요청 제한용 보안 기록, 학습 횟수·카드별 기록·완주·제출 시각, 질문·답변·피드백, 동의 시각·안내문 버전·만 14세 이상 확인 여부';
 out.refusal='동의하지 않아도 로그인 없는 복습은 가능합니다. 과제 제출·질문 등 학급 기능은 사용할 수 없으며, 담당 교사에게 대체 제출 방법을 문의하세요.';
 out.rights='열람·정정·삭제·처리정지 등은 위 담당자에게 요청할 수 있습니다. 학생 메뉴에서 동의 철회 및 앱 계정 삭제를 요청할 수 있습니다. 이미 내보낸 교사 자료와 클라우드 백업·로그의 삭제는 운영자가 별도로 처리합니다.';
 out.version='4.1-'+createHash('sha256').update(JSON.stringify(out)).digest('hex').slice(0,20);return out;
 }catch{return null;}
}
