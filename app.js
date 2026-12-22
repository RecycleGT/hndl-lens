'use strict';
/* HNDL-Lens deterministic core — also importable by node tests */
const clamp=(v,lo,hi,dflt)=>{v=Number(v);return Number.isFinite(v)?Math.min(hi,Math.max(lo,v)):dflt;};
function boundaryScore({uniq,gapMin,reuse,round}){
  uniq=clamp(uniq,0,100,0);gapMin=clamp(gapMin,1,10080,10080);reuse=!!reuse;round=!!round;
  let s=5; const why=[]; // residual: mint/burn metadata is always visible, never truly 0
  s+=uniq*0.45; if(uniq>60)why.push('unique amount is a fingerprint');
  const t=Math.max(0,40-12*Math.log10(Math.max(1,gapMin))); s+=t; if(gapMin<120)why.push('short mint→burn gap');
  if(reuse){s+=18;why.push('address reuse links both ends');}
  if(round)s-=8; // round amounts blend into crowd
  s=Math.round(Math.min(100,Math.max(0,s)));
  const fixes=[]; if(uniq>40)fixes.push('split into common denominations'); if(gapMin<1440)fixes.push('wait longer between mint and burn'); if(reuse)fixes.push('burn to a fresh address'); if(!fixes.length)fixes.push('already blends well — keep amounts common and addresses fresh');
  return {score:s,band:s>=70?'HIGH — easily linkable':s>=40?'MEDIUM — linkable with effort':'LOW — blends into the crowd',why,fixes};
}
function horizonVerdict(years,kind){
  years=clamp(years,0,100,0);
  const sens={salary:1.2,donation:1.1,business:1.15,personal:1}[kind]||1;
  const scen=[['CRQC early (~2030s)',8],['CRQC mid (~2040s)',18],['CRQC late (2050+)',30]].map(([name,crqc])=>{
    const exposed=years*sens>=crqc;
    return {name,verdict:exposed?'Secret outlives the EC layer — assume recorded ciphertexts/key material open':'Secret likely expires before this scenario bites',exposed};
  });
  return scen;
}
/* CRC32 (IEEE) */
const CRC_TABLE=(()=>{const t=[];for(let n=0;n<256;n++){let c=n;for(let k=0;k<8;k++)c=c&1?0xEDB88320^(c>>>1):c>>>1;t[n]=c>>>0;}return t;})();
function crc32(bytes){let c=0xFFFFFFFF;for(const b of bytes)c=CRC_TABLE[(c^b)&0xFF]^(c>>>8);return (c^0xFFFFFFFF)>>>0;}
const B58='123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
function b58decode(str){
  if(!/^[1-9A-HJ-NP-Za-km-z]+$/.test(str))throw new Error('invalid base58 character');
  let bytes=[0];
  for(const ch of str){const v=B58.indexOf(ch);let carry=v;for(let i=0;i<bytes.length;i++){carry+=bytes[i]*58;bytes[i]=carry&0xFF;carry>>=8;}while(carry){bytes.push(carry&0xFF);carry>>=8;}}
  let lead=0;while(str[lead]==='1')lead++;
  const body=bytes.reverse();
  // value 0 is encoded as leading '1's only; drop the placeholder zero byte
  const trimmed=(body.length===1&&body[0]===0)?[]:body;
  return new Uint8Array([...Array(lead).fill(0),...trimmed]);
}
function b58encode(bytes){
  let lead=0;while(lead<bytes.length&&bytes[lead]===0)lead++;
  const digits=[0];
  for(let i=lead;i<bytes.length;i++){let carry=bytes[i];
    for(let j=0;j<digits.length;j++){carry+=digits[j]<<8;digits[j]=carry%58;carry=(carry/58)|0;}
    while(carry){digits.push(carry%58);carry=(carry/58)|0;}}
  const body=(lead===bytes.length)?'':digits.reverse().map(d=>B58[d]).join('');
  return '1'.repeat(lead)+body;
}
function b64urlDecode(str){
  if(!/^[A-Za-z0-9_-]+={0,2}$/.test(str))throw new Error('invalid base64url character');
  let s=str.replace(/-/g,'+').replace(/_/g,'/');while(s.length%4)s+='=';
  const bin=atob(s);return Uint8Array.from(bin,c=>c.charCodeAt(0));
}
/* secp256k1 (BigInt, affine) — real demo keys + on-curve validation */
const SECP_P=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2Fn;
const SECP_N=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n;
const SECP_G={x:0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798n,
              y:0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8n};
const mod=(a,p=SECP_P)=>((a%p)+p)%p;
function modPow(a,e,p=SECP_P){let r=1n;a=mod(a,p);while(e>0n){if(e&1n)r=r*a%p;a=a*a%p;e>>=1n;}return r;}
const modInv=a=>modPow(a,SECP_P-2n);
/* Jacobian coordinates: one inversion total, fast enough on a phone */
function jacDouble(P){
  if(!P||P.y===0n)return null;
  const A=mod(P.x*P.x),B=mod(P.y*P.y),C=mod(B*B);
  const D=mod(2n*mod((P.x+B)*(P.x+B)-A-C)),E=mod(3n*A),F=mod(E*E);
  const x=mod(F-2n*D),y=mod(E*mod(D-x)-8n*C),z=mod(2n*P.y*P.z);
  return {x,y,z};
}
function jacAdd(P,Q){
  if(!P)return Q;if(!Q)return P;
  const z1z1=mod(P.z*P.z),z2z2=mod(Q.z*Q.z);
  const u1=mod(P.x*z2z2),u2=mod(Q.x*z1z1);
  const s1=mod(P.y*Q.z*z2z2),s2=mod(Q.y*P.z*z1z1);
  if(u1===u2)return s1===s2?jacDouble(P):null;
  const h=mod(u2-u1),i=mod(4n*h*h),j=mod(h*i),r=mod(2n*(s2-s1)),v=mod(u1*i);
  const x=mod(r*r-j-2n*v),y=mod(r*mod(v-x)-2n*s1*j),z=mod(mod((P.z+Q.z)*(P.z+Q.z)-z1z1-z2z2)*h);
  return {x,y,z};
}
function secp256k1Pubkey(priv){
  priv=mod(BigInt(priv),SECP_N);if(priv===0n)throw new Error('invalid private key');
  let R=null,Q={x:SECP_G.x,y:SECP_G.y,z:1n},k=priv;
  while(k>0n){if(k&1n)R=jacAdd(R,Q);Q=jacDouble(Q);k>>=1n;}
  const zi=modInv(R.z),zi2=mod(zi*zi);
  const ax=mod(R.x*zi2),ay=mod(R.y*zi2*zi);
  const out=new Uint8Array(33);out[0]=(ay&1n)?3:2;
  let x=ax;for(let i=32;i>=1;i--){out[i]=Number(x&0xFFn);x>>=8n;}
  return out;
}
function isOnCurveCompressed(bytes33){
  if(bytes33.length!==33||(bytes33[0]!==2&&bytes33[0]!==3))return false;
  let x=0n;for(let i=1;i<33;i++)x=(x<<8n)|BigInt(bytes33[i]);
  if(x>=SECP_P)return false;
  const rhs=mod(x*x*x+7n);
  return rhs===0n||modPow(rhs,(SECP_P-1n)/2n)===1n; // Legendre symbol: quadratic residue
}
function parsePayAddress(str){
  str=(str||'').trim(); if(!str)throw new Error('empty address');
  if(str.length>512)throw new Error('address too long');
  let bytes=null,encoding=null;
  // SDK 2.0.1 (src/keys/payAddress.ts): bs58.encode(authority||discovery||
  // encryption||nullifierCommitment||CRC32 big-endian). Docs describe the same
  // 135 bytes as Base64URL, so accept that only as a labeled non-SDK fallback.
  if(!/[-_=]/.test(str)){try{const b=b58decode(str);if(b.length===135){bytes=b;encoding='Base58';}}catch(e){}}
  if(!bytes){const b=b64urlDecode(str);if(b.length===135){bytes=b;encoding='Base64URL';}else if(!/[-_=]/.test(str))throw new Error(`expected 135 bytes, got ${b.length}`);else throw new Error(`expected 135 bytes, got ${b.length}`);}
  const body=bytes.slice(0,131);
  const storedBE=new DataView(bytes.buffer,bytes.byteOffset+131,4).getUint32(0,false);
  const calc=crc32(body);
  const crcOk=storedBE===calc; // SDK writes CRC32 via DataView.setUint32 = big-endian
  const hex=a=>[...a].map(b=>b.toString(16).padStart(2,'0')).join('');
  const keys=[bytes.slice(0,33),bytes.slice(33,66),bytes.slice(66,99)];
  return {encoding,bytes:135,crcOk,crcEndian:crcOk?'big-endian':null,
    sdkCompatible:encoding==='Base58'&&crcOk,
    onCurve:keys.map(isOnCurveCompressed),
    authority:hex(keys[0]),discovery:hex(keys[1]),encryption:hex(keys[2]),
    nullifierCommitment:hex(bytes.slice(99,131))};
}
function demoPayAddress(){
  const b=new Uint8Array(135);
  const rnd=new Uint8Array(32);
  for(const off of[0,33,66]){
    let priv=0n;
    do{crypto.getRandomValues(rnd);priv=0n;for(const x of rnd)priv=(priv<<8n)|BigInt(x);}while(priv===0n||priv>=SECP_N);
    b.set(secp256k1Pubkey(priv),off); // real on-curve compressed pubkey; private key discarded
  }
  crypto.getRandomValues(b.subarray(99,131)); // demo nullifier commitment bytes
  const c=crc32(b.slice(0,131));new DataView(b.buffer).setUint32(131,c,false); // big-endian, as SDK
  return b58encode(b); // SDK 2.0.1 canonical encoding (184 chars for real keys)
}
/* One-click demo profiles: set horizon + boundary inputs together */
const PRESETS={
  retail:{label:'Retail in a hurry',blurb:'Unique amount, 15-minute round-trip, reused address.',
    years:1,kind:'personal',uniq:95,gapMin:15,reuse:true,round:false},
  privacy:{label:'Privacy-conscious',blurb:'Common denomination, 3-day gap, fresh address.',
    years:10,kind:'personal',uniq:10,gapMin:4320,reuse:false,round:true},
  hndl:{label:'HNDL high-value',blurb:'Business payment that must stay secret 15 years.',
    years:15,kind:'business',uniq:60,gapMin:1440,reuse:false,round:false},
};
/* Migration simulator: the recommended-fix version of a boundary input.
   Idempotent and never worse: common denomination, >=3-day gap, fresh
   address, round amount. Quantum layer is NOT fixed by hygiene — the
   report says so explicitly instead of implying a PQ upgrade exists. */
function applyFixes(input){
  input=input||{};
  return {uniq:Math.min(clamp(input.uniq,0,100,0),10),
    gapMin:Math.max(clamp(input.gapMin,1,10080,10080),4320),
    reuse:false,round:true};
}
function beforeAfter(input){
  const before=boundaryScore(input),fixed=applyFixes(input),after=boundaryScore(fixed);
  return {before,fixedInput:fixed,after,delta:before.score-after.score};
}
const mdSafe=s=>String(s==null?'':s).replace(/[`#\r\n<>[\]()]/g,' ').slice(0,300);
/* Exportable audit report. generatedAt is injected so tests stay deterministic. */
function buildReport(state){
  state=state||{};
  const years=clamp(state.years,1,25,10);
  const kind=['salary','donation','business','personal'].includes(state.kind)?state.kind:'personal';
  const boundary={uniq:clamp(state.uniq,0,100,0),gapMin:clamp(state.gapMin,1,10080,10080),
    reuse:!!state.reuse,round:!!state.round};
  const ba=beforeAfter(boundary);
  const checklist=[
    ...ba.before.fixes.map(f=>'Boundary: '+f),
    'Quantum: secp256k1 authority/encryption/discovery keys are Shor-broken — treat recorded ciphertexts as future-readable; hygiene fixes do not change this.',
    'Quantum: Groth16/BN254 wrapper is not quantum-safe per Anoma spec; RISC Zero STARK core is hash-based.',
    'Integration: verify domain separation / chain binding before reusing any signature scheme across chains (replay risk), and budget gas for large PQ signatures (ML-DSA/SLH-DSA) if migrating.',
    'Disclosure: a shared receipt permanently links that payment — disclose selectively.',
  ];
  return {tool:'HNDL-Lens',version:2,generatedAt:mdSafe(state.generatedAt||''),
    preset:state.preset&&PRESETS[state.preset]?state.preset:null,
    horizon:{years,kind,scenarios:horizonVerdict(years,kind)},
    boundary:{input:boundary,...ba.before},
    migration:{fixedInput:ba.fixedInput,after:ba.after,delta:ba.delta},
    payAddress:state.payAddress||null,
    checklist,
    disclaimer:'Educational simulation, client-side only. Scores are estimates, not measurements. No wallet, no private keys.'};
}
function reportMarkdown(r){
  const L=['# HNDL-Lens privacy audit',''];
  if(r.generatedAt)L.push('Generated: '+mdSafe(r.generatedAt),'');
  if(r.preset)L.push('Profile: **'+mdSafe(PRESETS[r.preset].label)+'**','');
  L.push('## Secrecy horizon','',
    '- Horizon: '+r.horizon.years+' years ('+mdSafe(r.horizon.kind)+')');
  for(const s of r.horizon.scenarios)L.push('- '+mdSafe(s.name)+': '+(s.exposed?'EXPOSED':'likely safe')+' — '+mdSafe(s.verdict));
  L.push('','## Boundary leak (mint → pool → burn)','',
    '- Inputs: uniqueness '+r.boundary.input.uniq+'/100, gap '+r.boundary.input.gapMin+' min, address reuse '+(r.boundary.input.reuse?'yes':'no')+', round amount '+(r.boundary.input.round?'yes':'no'),
    '- Before fixes: **'+r.boundary.score+'/100** — '+mdSafe(r.boundary.band),
    '- After recommended fixes: **'+r.migration.after.score+'/100** — '+mdSafe(r.migration.after.band)+' (Δ −'+r.migration.delta+')',
    '- Fixed inputs: uniqueness '+r.migration.fixedInput.uniq+'/100, gap '+r.migration.fixedInput.gapMin+' min, fresh address, round amount');
  if(r.boundary.why.length)L.push('- Why: '+r.boundary.why.map(mdSafe).join('; '));
  if(r.payAddress){const a=r.payAddress;
    L.push('','## Pay Address dissection','',
      '- Encoding: '+mdSafe(a.encoding)+' · 135 bytes · CRC32 '+(a.crcOk?'valid (big-endian)':'MISMATCH')+(a.sdkCompatible?' · SDK 2.0.1 format':''),
      '- Authority (secp256k1, Shor-broken, '+(a.onCurve[0]?'on-curve':'NOT on curve')+'): `'+mdSafe(a.authority)+'`',
      '- Discovery (secp256k1, Shor-broken, '+(a.onCurve[1]?'on-curve':'NOT on curve')+'): `'+mdSafe(a.discovery)+'`',
      '- Encryption (secp256k1, Shor-broken, '+(a.onCurve[2]?'on-curve':'NOT on curve')+'): `'+mdSafe(a.encryption)+'`',
      '- Nullifier commitment (SHA-256, Grover-halved): `'+mdSafe(a.nullifierCommitment)+'`');}
  L.push('','## Privacy hygiene checklist','');
  for(const c of r.checklist)L.push('- [ ] '+mdSafe(c));
  L.push('','---','',mdSafe(r.disclaimer),'');
  return L.join('\n');
}
const reportJSON=r=>JSON.stringify(r,null,2)+'\n';
if(typeof module!=='undefined')module.exports={boundaryScore,horizonVerdict,crc32,parsePayAddress,demoPayAddress,secp256k1Pubkey,isOnCurveCompressed,b58decode,b58encode,PRESETS,applyFixes,beforeAfter,buildReport,reportMarkdown,reportJSON};
if(typeof document!=='undefined'){
  const $=id=>document.getElementById(id);
  const card=(title,text)=>{const d=document.createElement('div');d.className='card';
    const b=document.createElement('b');b.textContent=title;
    const p=document.createElement('p');p.textContent=text;d.append(b,p);return d;};
  function horizon(){const y=+$('years').value;$('yearsOut').textContent=y+' years';
    $('horizonOut').replaceChildren(...horizonVerdict(y,$('kind').value)
      .map(s=>card(s.name,(s.exposed?'🔴 ':'🟢 ')+s.verdict)));}
  function boundary(){const uniq=+$('uniq').value,gap=+$('gap').value;
    $('uniqOut').textContent=uniq+'/100';$('gapOut').textContent=gap<60?gap+' min':gap<1440?(gap/60).toFixed(1)+' h':(gap/1440).toFixed(1)+' days';
    const r=boundaryScore({uniq,gapMin:gap,reuse:$('reuse').checked,round:$('round').checked});
    $('bar').style.width=r.score+'%';$('score').textContent=r.score+'/100 — '+r.band;
    $('fixes').textContent=(r.why.length?'Why: '+r.why.join('; ')+'. ':'')+'Fix: '+r.fixes.join('; ')+'.';}
  let activePreset=null,showAfter=false,lastAddress=null;
  const currentInput=()=>({uniq:+$('uniq').value,gapMin:+$('gap').value,reuse:$('reuse').checked,round:$('round').checked});
  function renderBeforeAfter(){
    const box=$('beforeAfter');box.hidden=!showAfter;
    $('toggleFixes').setAttribute('aria-pressed',String(showAfter));
    $('toggleFixes').textContent=showAfter?'Hide after-fixes comparison':'Apply recommended fixes — see before / after';
    if(!showAfter)return;
    const ba=beforeAfter(currentInput());
    box.replaceChildren(
      card('Before — '+ba.before.score+'/100',ba.before.band+'. '+(ba.before.why.join('; ')||'No major linkability signals.')),
      card('After fixes — '+ba.after.score+'/100','Δ −'+ba.delta+' points. '+ba.after.band+'. Common denomination, ≥3-day gap, fresh address, round amount.'),
      card('Honest limit','Hygiene fixes the boundary leak only. The secp256k1 keyring and Groth16 wrapper stay Shor-broken until a post-quantum migration ships.'));
  }
  const boundaryAll=()=>{boundary();renderBeforeAfter();};
  ['years','kind'].forEach(id=>$(id).addEventListener('input',horizon));
  ['uniq','gap','reuse','round'].forEach(id=>$(id).addEventListener('input',boundaryAll));
  document.querySelectorAll('[data-preset]').forEach(btn=>btn.onclick=()=>{
    const p=PRESETS[btn.dataset.preset];if(!p)return;activePreset=btn.dataset.preset;
    $('years').value=p.years;$('kind').value=p.kind;$('uniq').value=p.uniq;
    $('gap').value=p.gapMin;$('reuse').checked=p.reuse;$('round').checked=p.round;
    document.querySelectorAll('[data-preset]').forEach(b=>b.setAttribute('aria-pressed',String(b===btn)));
    horizon();boundaryAll();
    const r=boundaryScore(currentInput());
    $('presetStatus').textContent=p.label+' applied — boundary score '+r.score+'/100 ('+r.band+'). Horizon and calculator below are set; tweak any slider to explore.';
  });
  $('toggleFixes').onclick=()=>{showAfter=!showAfter;renderBeforeAfter();};
  $('useFixed').onclick=()=>{const f=applyFixes(currentInput());
    $('uniq').value=f.uniq;$('gap').value=f.gapMin;$('reuse').checked=f.reuse;$('round').checked=f.round;
    boundaryAll();$('presetStatus').textContent='Recommended fixes applied to the calculator.';};
  $('demo').onclick=()=>{$('addr').value=demoPayAddress();$('parse').click();};
  $('parse').onclick=()=>{try{const r=parsePayAddress($('addr').value);lastAddress=r;
    const curve=i=>r.onCurve[i]?'on-curve ✓':'NOT on curve ✗';
    $('addrOut').replaceChildren(
      card('Encoding',r.encoding+' · 135 bytes · CRC32 '+(r.crcOk?'✓ valid (big-endian)':'✗ MISMATCH')+(r.sdkCompatible?' · SDK 2.0.1 format ✓':r.encoding==='Base64URL'?' · docs format, not SDK encoding':'')),
      card('Authority pubkey (secp256k1 · Shor-broken · '+curve(0)+')',r.authority),
      card('Discovery pubkey (secp256k1 · Shor-broken · '+curve(1)+')',r.discovery),
      card('Encryption pubkey (secp256k1 · Shor-broken — HNDL target · '+curve(2)+')',r.encryption),
      card('Nullifier commitment (SHA-256 · Grover-halved)',r.nullifierCommitment));
  }catch(e){lastAddress=null;$('addrOut').replaceChildren(card('Invalid Pay Address',e.message));}};
  function download(name,text,type){
    const a=document.createElement('a');
    a.href=URL.createObjectURL(new Blob([text],{type}));a.download=name;
    document.body.append(a);a.click();a.remove();
    setTimeout(()=>URL.revokeObjectURL(a.href),4000);
  }
  const exportReport=fmt=>{
    let addr=lastAddress;
    if($('addr').value.trim()&&!addr){try{addr=parsePayAddress($('addr').value);}catch(e){addr=null;}}
    const r=buildReport({generatedAt:new Date().toISOString(),preset:activePreset,
      years:+$('years').value,kind:$('kind').value,...currentInput(),payAddress:addr});
    if(fmt==='md')download('hndl-lens-audit.md',reportMarkdown(r),'text/markdown');
    else download('hndl-lens-audit.json',reportJSON(r),'application/json');
    $('exportStatus').textContent='Report downloaded ('+fmt.toUpperCase()+') — generated locally, nothing uploaded.';
  };
  $('exportMd').onclick=()=>exportReport('md');
  $('exportJson').onclick=()=>exportReport('json');
  horizon();boundaryAll();
}
