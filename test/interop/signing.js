import { Client } from 'k6/x/soap';
import http from 'k6/http';
import { check } from 'k6';
import checkPlainBuilds, {buildEcho, expectedValue, operation, soapVersions} from './signing-inputs.js';

export { options } from './signing-inputs.js';

// Public synthetic fixture identities only. k6 owns file inputs and HTTP.
const cert=open('../../internal/wssec/testdata/signing-cert.pem','b');
const key=open('../../internal/wssec/testdata/signing-key.pem','b');
const cases=[];
for(const version of soapVersions) {
  const create=(token,mode)=>new Client({url:__ENV.SOAP_INTEROP_URL+'/'+mode+version.replace('.',''),soapVersion:version,debug:true,keys:{signing:{cert,key}},security:{sign:{},verify:{signature:false},...(token?{usernameToken:{user:'fixture-user',password:'fixture-password',passwordType:token}}:{})}});
  cases.push({client:create(null,'sig'),token:false});
  for(const type of ['PasswordDigest','PasswordText'])cases.push({client:create(type,'sigut'),bodyOnly:create(null,'sigut'),token:true});
}
function send(request,body,wantFault) {
  const response=http.post(request.url,body,{headers:request.headers,timeout:'5s',redirects:0,responseType:'text'});
  check(response,{'Apache validates exact signed wire or returns SOAP fault':r=>wantFault?r.status===500&&r.body.includes('Fault'):r.status===200&&r.body.includes(expectedValue)});
}
export default function() {
  checkPlainBuilds();
  for(const {client,bodyOnly,token} of cases) {
    const request=buildEcho(client, operation);
    send(request,request.body,false);
    send(request,request.body.replace(expectedValue,'tampered'),true);
    send(request,request.body.replace(/(<wsu:Created[^>]*>)([^<]+)/,(_,prefix,created)=>prefix+new Date(Date.parse(created)+1000).toISOString()),true);
    if(token) {
      send(request,request.body.replace('fixture-user','tampered-user'),true);
      // A valid two-reference signature plus a valid but unsigned UsernameToken
      // must fail the independent coverage policy, even with correct credentials.
      const uncovered=buildEcho(bodyOnly, operation);
      const freshToken=buildEcho(client, operation);
      const match=freshToken.body.match(/<wsse:UsernameToken\b[^>]*>[\s\S]*?<\/wsse:UsernameToken>/);
      if(!match)throw new Error('missing token for coverage control');
      send(uncovered,uncovered.body.replace('<wsse:BinarySecurityToken',match[0]+'<wsse:BinarySecurityToken'),true);
    }
  }
}
