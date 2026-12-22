'use strict';
/* HNDL-Lens deterministic core — also importable by node tests */
const clamp=(v,lo,hi,dflt)=>{v=Number(v);return Number.isFinite(v)?Math.min(hi,Math.max(lo,v)):dflt;};
function boundaryScore({uniq,gapMin,reuse,round}){
  uniq=clamp(uniq,0,100,0);gapMin=clamp(gapMin,1,10080,10080);reuse=!!reuse;round=!!round;
  let s=0; const why=[];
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
if(typeof module!=='undefined')module.exports={boundaryScore,horizonVerdict,crc32,parsePayAddress,demoPayAddress,secp256k1Pubkey,isOnCurveCompressed,b58decode,b58encode};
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
  ['years','kind'].forEach(id=>$(id).addEventListener('input',horizon));
  ['uniq','gap','reuse','round'].forEach(id=>$(id).addEventListener('input',boundary));
  $('demo').onclick=()=>{$('addr').value=demoPayAddress();$('parse').click();};
  $('parse').onclick=()=>{try{const r=parsePayAddress($('addr').value);
    const curve=i=>r.onCurve[i]?'on-curve ✓':'NOT on curve ✗';
    $('addrOut').replaceChildren(
      card('Encoding',r.encoding+' · 135 bytes · CRC32 '+(r.crcOk?'✓ valid (big-endian)':'✗ MISMATCH')+(r.sdkCompatible?' · SDK 2.0.1 format ✓':r.encoding==='Base64URL'?' · docs format, not SDK encoding':'')),
      card('Authority pubkey (secp256k1 · Shor-broken · '+curve(0)+')',r.authority),
      card('Discovery pubkey (secp256k1 · Shor-broken · '+curve(1)+')',r.discovery),
      card('Encryption pubkey (secp256k1 · Shor-broken — HNDL target · '+curve(2)+')',r.encryption),
      card('Nullifier commitment (SHA-256 · Grover-halved)',r.nullifierCommitment));
  }catch(e){$('addrOut').replaceChildren(card('Invalid Pay Address',e.message));}};
  horizon();boundary();
}
