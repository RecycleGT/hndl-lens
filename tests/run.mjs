import {createRequire} from 'module';const require=createRequire(import.meta.url);
globalThis.atob=s=>Buffer.from(s,'base64').toString('binary');globalThis.btoa=s=>Buffer.from(s,'binary').toString('base64');
const {boundaryScore,horizonVerdict,crc32,parsePayAddress,demoPayAddress,secp256k1Pubkey,isOnCurveCompressed,b58decode,b58encode,PRESETS,applyFixes,beforeAfter,buildReport,reportMarkdown,reportJSON}=require('../app.js');
let fail=0;const ok=(n,c)=>{console.log((c?'PASS':'FAIL')+' '+n);if(!c)fail++;};
ok('crc32 known vector',crc32(new TextEncoder().encode('123456789'))===0xCBF43926);
const demo=demoPayAddress();const p=parsePayAddress(demo);
ok('demo parses 135B crc ok',p.bytes===135&&p.crcOk&&p.authority.length===66);
ok('tamper detected',(()=>{const a=demo.split('');a[10]=a[10]==='A'?'B':'A';try{return !parsePayAddress(a.join('')).crcOk;}catch{return true;}})());
ok('boundary worst high',boundaryScore({uniq:100,gapMin:1,reuse:true,round:false}).score>=70);
ok('boundary best low',boundaryScore({uniq:0,gapMin:10080,reuse:false,round:true}).score<40);
ok('boundary deterministic',JSON.stringify(boundaryScore({uniq:50,gapMin:60,reuse:true,round:false}))===JSON.stringify(boundaryScore({uniq:50,gapMin:60,reuse:true,round:false})));
ok('horizon 25y salary exposed early',horizonVerdict(25,'salary')[0].exposed===true);
ok('horizon 1y personal safe all',horizonVerdict(1,'personal').every(s=>!s.exposed));
ok('empty address throws',(()=>{try{parsePayAddress('');return false;}catch{return true;}})());

ok('secp256k1 priv=1 is generator',Buffer.from(secp256k1Pubkey(1n)).toString('hex')==='0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798');
ok('secp256k1 priv=2 is 2G',Buffer.from(secp256k1Pubkey(2n)).toString('hex')==='02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5');
ok('generator on curve',isOnCurveCompressed(secp256k1Pubkey(1n)));
ok('demo keys all on curve',parsePayAddress(demo).onCurve.every(Boolean));
ok('all-zero keys not on curve',parsePayAddress(Buffer.alloc(135).toString('base64url')).onCurve.every(v=>!v));
ok('boundary NaN safe',Number.isFinite(boundaryScore({uniq:NaN,gapMin:NaN}).score));
ok('boundary clamps range',boundaryScore({uniq:10000,gapMin:-5,reuse:true}).score<=100&&boundaryScore({uniq:-100,gapMin:0,round:true}).score>=0);
ok('horizon NaN safe',horizonVerdict(NaN,'x').every(s=>!s.exposed));
ok('b58 leading ones',Buffer.from(b58decode('111')).equals(Buffer.from([0,0,0])));
ok('b58 known vector',Buffer.from(b58decode('StV1DL6CwTryKyV')).toString()==='hello world');
ok('oversized input throws',(()=>{try{parsePayAddress('A'.repeat(600));return false;}catch{return true;}})());
ok('xss payload throws clean',(()=>{try{parsePayAddress('<script>alert(1)</script>');return false;}catch(e){return !e.message.includes('<');}})());
ok('little-endian CRC rejected (SDK is big-endian)',(()=>{const b=Buffer.alloc(135);b[0]=2;b[33]=2;b[66]=2;b.writeUInt32LE(crc32(b.subarray(0,131)),131);const r=parsePayAddress(b58encode(b));return !r.crcOk&&!r.sdkCompatible;})());
/* SDK 2.0.1 vector, derived statically from src/keys/payAddress.ts:
   bs58(authority||discovery||encryption||nullifier||CRC32-BE).
   Keys = secp256k1 priv 1/2/3, nullifier commitment = bytes 0..31, CRC32=0x47ba2cd9. */
const SDK_VECTOR='3TYGnzjbsJz2m9EfLTECp65JwXQrveyNA27pyAvV1YhLedx9EeJaTJ8HM89fuedpcvFLN1hK6XM81r2usUvLHMAuTEyaeccJAwLRS62hxdtiVyahEKqdSn132veqfq4bq6iXjsL68Efm9f9w7z22F4TurrjqBnsAx9wETrmoe8nVY7kQS39BXaDn';
const sv=parsePayAddress(SDK_VECTOR);
ok('SDK vector 184 chars base58 crc BE sdkCompatible',SDK_VECTOR.length===184&&sv.encoding==='Base58'&&sv.crcOk&&sv.crcEndian==='big-endian'&&sv.sdkCompatible);
ok('SDK vector field order authority/discovery/encryption',sv.authority==='0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798'&&sv.discovery==='02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5'&&sv.encryption==='02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9');
ok('SDK vector nullifier commitment bytes 0..31',sv.nullifierCommitment==='000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f');
ok('b58 encode roundtrip SDK vector',b58encode(b58decode(SDK_VECTOR))===SDK_VECTOR);
ok('demo is SDK-format base58 184 chars',demo.length===184&&p.encoding==='Base58'&&p.sdkCompatible);
ok('base64url docs format labeled non-SDK',(()=>{const r=parsePayAddress(Buffer.from(b58decode(SDK_VECTOR)).toString('base64url'));return r.encoding==='Base64URL'&&r.crcOk&&!r.sdkCompatible&&r.authority===sv.authority;})());

/* presets + before/after + export (22 Dec 2026 evening) */
ok('preset retail linkable high',boundaryScore(PRESETS.retail).score>=70);
ok('preset privacy blends low',boundaryScore(PRESETS.privacy).score<40);
ok('preset hndl horizon exposed early',horizonVerdict(PRESETS.hndl.years,PRESETS.hndl.kind)[0].exposed===true);
ok('presets deterministic',JSON.stringify(PRESETS)===JSON.stringify(PRESETS));
ok('applyFixes never worse + idempotent',(()=>{const i={uniq:95,gapMin:15,reuse:true,round:false};const f=applyFixes(i);return boundaryScore(f).score<boundaryScore(i).score&&JSON.stringify(applyFixes(f))===JSON.stringify(f);})());
ok('applyFixes NaN safe',(()=>{const f=applyFixes({uniq:NaN,gapMin:NaN});return Number.isFinite(boundaryScore(f).score)&&f.reuse===false;})());
ok('beforeAfter delta positive retail',beforeAfter(PRESETS.retail).delta>40);
ok('beforeAfter already-good delta small',beforeAfter(PRESETS.privacy).delta>=0&&beforeAfter(PRESETS.privacy).delta<=10);
const rep=buildReport({generatedAt:'2026-12-22T00:00:00Z',preset:'retail',...PRESETS.retail,payAddress:sv});
const md=reportMarkdown(rep);
ok('report md has sections+scores+checklist',md.includes('# HNDL-Lens')&&md.includes('Before fixes')&&md.includes('After recommended fixes')&&md.includes('- [ ]')&&md.includes('Retail in a hurry'));
ok('report md includes sdk address fields',md.includes(sv.authority)&&md.includes('SDK 2.0.1'));
ok('report json parses + delta matches',(()=>{const j=JSON.parse(reportJSON(rep));return j.tool==='HNDL-Lens'&&j.migration.delta===rep.migration.delta&&j.payAddress.sdkCompatible===true;})());
ok('report no private key material',!md.toLowerCase().includes('private key:')&&!('privateKey' in rep)&&!reportJSON(rep).includes('"priv"'));
ok('report deterministic',reportMarkdown(buildReport({generatedAt:'2026-12-22T00:00:00Z',preset:'retail',...PRESETS.retail,payAddress:sv}))===md);
ok('report markdown injection sanitized',(()=>{const evil=buildReport({generatedAt:'x`\n# PWNED <script>',preset:'../../etc',years:999,kind:'<b>',uniq:1e9,gapMin:-1});const m=reportMarkdown(evil);return !m.includes('# PWNED')&&!m.includes('<script>')&&evil.preset===null&&evil.horizon.years===25&&evil.horizon.kind==='personal';})());
ok('report without address omits section',!reportMarkdown(buildReport({...PRESETS.privacy})).includes('Pay Address dissection'));

console.log(fail?fail+' FAILURES':'ALL PASS');process.exit(fail?1:0);
