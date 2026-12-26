// Une page publique et un article par site, comme un visiteur : on note seulement les noms d'hôtes demandés.
const p=require('puppeteer-core'),fs=require('fs'),dns=require('dns').promises;
const [,,shard,total,listFile]=process.argv;
const rules=listFile?fs.readFileSync(listFile,'utf8').split('\n').slice(1).filter(Boolean):null;
const E=new Set(),S=new Set();if(rules)for(const l of rules)(l[0]=='e'?E:S).add(l.slice(2));
const blocked=h=>{if(!rules)return false;if(E.has(h))return true;const a=h.split('.');for(let i=0;i<a.length;i++)if(S.has(a.slice(i).join('.')))return true;return false;};
const cn={};async function chain(h){if(h in cn)return cn[h];let out=[],x=h;try{for(let i=0;i<6;i++){const r=await dns.resolveCname(x);x=r[0].toLowerCase();out.push(x);}}catch(e){}return cn[h]=out;}
const all=[];for(const l of fs.readFileSync(__dirname+'/sites.txt','utf8').trim().split('\n')){const [c,...s]=l.split(' ');for(const x of s)all.push([c,x]);}
const mine=all.filter((_,i)=>i%total==shard);const wait=ms=>new Promise(r=>setTimeout(r,ms));
const words="^(tout accepter|accepter tout|accepter et fermer|accepter & fermer|accepter et continuer|accepter & continuer|j['’]accepte|accepter|accept all|accept|ok, tout accepter|accepter les cookies|d['’]accord|ok|agree|i agree|autoriser tous les cookies|oui, j['’]accepte)";
async function consent(page){for(const f of page.frames()){try{const d=await f.evaluate(src=>{const w=new RegExp(src,'i');
 for(const s of ['#didomi-notice-agree-button','#onetrust-accept-btn-handler','.sd-cmp-JnaLO','#axeptio_btn_acceptAll','#footer_tc_privacy_button_2','#footer_tc_privacy_button_3','#popin_tc_privacy_button_2','#popin_tc_privacy_button_3','[data-testid="uc-accept-all-button"]','#truste-consent-button']){const b=document.querySelector(s);if(b&&b.offsetParent!==null){b.click();return s;}}
 for(const b of document.querySelectorAll('button,a[role=button],[role=button],a.button,input[type=button],input[type=submit]')){const t=(b.innerText||b.value||'').trim();if(t.length<45&&w.test(t)&&b.offsetWidth>0){b.click();return t;}}return null;},words);if(d)return d;}catch(e){}}return null;}
(async()=>{const b=await p.launch({executablePath:'/usr/bin/google-chrome',headless:'new',args:['--no-sandbox','--lang=fr-FR','--disable-quic']});
for(const [cat,site] of mine){const seen=new Map();let ctx;const t0=Date.now();
 try{ctx=await b.createBrowserContext();const page=await ctx.newPage();await page.setViewport({width:412,height:915,isMobile:true,hasTouch:true,deviceScaleFactor:2});
 await page.setUserAgent('Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Mobile Safari/537.36');await page.setExtraHTTPHeaders({'Accept-Language':'fr-FR,fr;q=0.9'});
 await page.setRequestInterception(true);let nb=0,errs=0;page.on('pageerror',()=>errs++);
 page.on('request',async r=>{let h;try{h=new URL(r.url()).hostname.toLowerCase();}catch(e){}if(!h||!/^https?:/.test(r.url()))return r.continue().catch(()=>{});
  let hit=blocked(h);if(!hit&&rules){for(const x of await chain(h))if(blocked(x)){hit=true;break;}}
  const k=seen.get(h)||{n:0,t:new Set(),b:hit,p:[],g:new Set()};const all=r.url().slice(0,6000)+' '+String(r.postData()||'').slice(0,20000);
  if(/gdpr_consent|gdprConsent|tcString|us_privacy|consent_string|[?&]tcf?=C[A-Za-z0-9_-]{20}/.test(all))k.g.add('consentement');if(all.slice(new URL(r.url()).origin.length).includes(site))k.g.add('page');if(/"(?:bidfloor|imp|adUnit(?:Code|Path)?|placementId|bidder)"|[?&](?:bidfloor|iu|prev_iu|adunit|slotname|correlator)=/i.test(all))k.g.add('enchere');if(k.p.length<3){const w=new URL(r.url()).pathname.slice(0,70);if(!k.p.includes(w))k.p.push(w);}k.n++;k.t.add(r.resourceType());seen.set(h,k);if(hit){nb++;r.abort('namenotresolved').catch(()=>{});}else r.continue().catch(()=>{});});
 page.on('response',r=>{try{const k=seen.get(new URL(r.url()).hostname.toLowerCase());if(!k)return;const H=r.headers(),n=Number(H['content-length']||-1);if(/^image\//.test(H['content-type']||'')&&n>=0&&n<150)k.g.add('invisible');if(r.status()===204&&r.request().method()!=='OPTIONS')k.g.add('vide');if(/[=][A-Za-z0-9%._~-]{12,}.*(?:max-age=\d{7,}|expires=)/i.test(H['set-cookie']||''))k.g.add('temoin');}catch(e){}});
 page.on('dialog',d=>d.dismiss().catch(()=>{}));
 let status='?';for(const u of ['https://www.'+site+'/','https://'+site+'/']){try{const r=await page.goto(u,{waitUntil:'domcontentloaded',timeout:30000});status=r?r.status():'?';break;}catch(e){status='ERR '+String(e.message).split('\n')[0].slice(0,60);}}
 await wait(5000);const c=await consent(page);await wait(5000);for(let i=0;i<6;i++){await page.evaluate(()=>window.scrollBy(0,900)).catch(()=>{});await wait(900);}
 const info=async()=>page.evaluate(()=>({t:document.title.slice(0,60),n:(document.body.innerText||'').length,l:document.links.length,f:document.forms.length,i:document.images.length,v:document.querySelectorAll('video').length})).catch(()=>null);
 const a=await info();let u=null;
 if(!['banque','public','sante','video','service'].includes(cat)){u=await page.evaluate(()=>{const root=h=>h.replace(/^www\./,'').split('.').slice(-2).join('.');let best=null,m=0;for(const x of document.links){const t=(x.innerText||'').trim().length;if(root(x.hostname)===root(location.hostname)&&x.pathname.length>25&&t>m&&t<200){m=t;best=x.href;}}return best;}).catch(()=>null);
  if(u){await page.goto(u,{waitUntil:'domcontentloaded',timeout:25000}).catch(()=>{});await wait(3000);await consent(page);for(let i=0;i<8;i++){await page.evaluate(()=>window.scrollBy(0,900)).catch(()=>{});await wait(800);}}}
 const z=u?await info():null;console.log('PAGE '+JSON.stringify({cat,site,status,consent:c,a,z,errs,bloques:nb,s:Math.round((Date.now()-t0)/1000)}));
 for(const [h,k] of seen){const own=h===site||h.endsWith('.'+site);const ch=own?await chain(h):[];console.log('H '+[cat,site,h,k.n,[...k.t].join('+'),k.b?'B':'-',own?'own':'tiers',ch.join('>'),k.p.join(' '),[...k.g].join('+')].join('\t'));}
 }catch(e){console.log('PAGE '+JSON.stringify({cat,site,erreur:String(e.message).slice(0,90)}));}finally{if(ctx)await ctx.close().catch(()=>{});}
}await b.close();})();
