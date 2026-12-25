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

const PAGES=['https://www.dailymotion.com/fr','https://www.cnews.fr/','https://www.aufeminin.com/','https://www.doctissimo.fr/','https://www.marmiton.org/','https://www.leparisien.fr/','https://www.franceinfo.fr/en-direct/tv.html','https://www.rtl.fr/','https://www.bfmtv.com/en-direct/','https://www.lequipe.fr/tv/'];
(async()=>{const b=await p.launch({executablePath:'/usr/bin/google-chrome',headless:'new',args:['--no-sandbox','--lang=fr-FR','--autoplay-policy=no-user-gesture-required','--disable-quic']});
for(const u0 of PAGES){let ctx;try{ctx=await b.createBrowserContext();const page=await ctx.newPage();await page.setViewport({width:1200,height:900});await page.setUserAgent('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36');
await page.setRequestInterception(true);let nb=0,media=0;const bl={};page.on('request',async r=>{let h='';try{h=new URL(r.url()).hostname.toLowerCase();}catch(e){}if(!/^https?:/.test(r.url()))return r.continue().catch(()=>{});let hit=blocked(h);if(!hit)for(const x of await chain(h))if(blocked(x)){hit=true;break;}
 if(hit){nb++;bl[h]=1;r.abort('namenotresolved').catch(()=>{});}else{if(/\.(m3u8|ts|m4s|mp4)(\?|$)/.test(r.url()))media++;r.continue().catch(()=>{});}});page.on('dialog',d=>d.dismiss().catch(()=>{}));
await page.goto(u0,{waitUntil:'domcontentloaded',timeout:35000}).catch(()=>{});await wait(5000);await consent(page);await wait(3000);let u=u0;
if(!/direct|\/tv/.test(u0)){u=await page.evaluate(()=>{for(const x of document.links)if(/\/video\/|\/videos?[-\/]|video-/.test(x.pathname)&&x.pathname.length>18&&x.hostname.includes(location.hostname.replace('www.','')))return x.href;return null;}).catch(()=>null)||u0;if(u!==u0){await page.goto(u,{waitUntil:'domcontentloaded',timeout:35000}).catch(()=>{});await wait(4000);await consent(page);}}
for(let i=0;i<4;i++){await page.evaluate(()=>window.scrollBy(0,350)).catch(()=>{});await wait(700);}
for(const f of page.frames())await f.evaluate(()=>{for(const v of document.querySelectorAll('video')){v.muted=true;v.play().catch(()=>{});}}).catch(()=>{});
await wait(25000);let t=[];for(const f of page.frames()){try{t.push(...await f.evaluate(()=>[...document.querySelectorAll('video')].map(v=>Math.round(v.currentTime))));}catch(e){}}
console.log('VIDEO '+JSON.stringify({u:u.slice(0,90),videos:t.length,lu:Math.max(0,...t),media,bloques:nb,dm:Object.keys(bl).filter(h=>/dm-event|viously|dmxleo|bitmovin|trvdp|flashb/.test(h))}));}catch(e){console.log('VIDEO '+u0+' erreur '+String(e.message).slice(0,60));}finally{if(ctx)await ctx.close().catch(()=>{});}}
await b.close();})();
