import { createHmac, timingSafeEqual, randomUUID } from 'node:crypto';
import seed from './seed.mjs';
const levels=['5e','4e','3e','Tous'];
const validId=s=>typeof s==='string' && /^[0-9]{1,12}$/.test(s);
const norm=s=>String(s??'').trim().normalize('NFC');
const str=(s,max=160)=>norm(s).slice(0,max);
const eq=(a,b)=>{a=Buffer.from(String(a));b=Buffer.from(String(b));return a.length===b.length&&timingSafeEqual(a,b)};
const err=(status,message)=>Object.assign(new Error(message),{status});
const requireOk=(v,msg)=>{if(!v)throw err(400,msg)};
const hash=(secret,v)=>createHmac('sha256',secret).update(v).digest('base64url');
const meta=({html,...rest})=>rest;
export function makeHandler(store,env){
 const secret=env.SESSION_SECRET, password=env.ADMIN_CODE;
 const initial={classes:[],activities:seed};
 const get=async()=>await store.get('state',{type:'json'})??structuredClone(initial);
 const save=async state=>{if(Buffer.byteLength(JSON.stringify(state))>30_000_000)throw err(400,'Capacité de cette version atteinte. Supprimez des activités.');await store.setJSON('state',state)};
 const sign=p=>{const b=Buffer.from(JSON.stringify(p)).toString('base64url');return b+'.'+hash(secret,b)};
 const verify=t=>{try{const [b,s,...extra]=String(t).split('.');if(extra.length||!b||!s||!eq(hash(secret,b),s))return null;const p=JSON.parse(Buffer.from(b,'base64url'));return p.exp>Date.now()?p:null}catch{return null}};
 const idHash=(classId,id)=>hash(secret,'id:'+classId+':'+id);
 const allowed=(a,c)=>a.published&&(a.level==='Tous'||a.level===c.level)&&(!a.classes.length||a.classes.includes(c.id));
 const respond=(data,status=200)=>new Response(JSON.stringify(data),{status,headers:{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'}});
 return async request=>{try{
  if(request.method!=='POST')return respond({error:'Méthode refusée'},405);
  if(request.headers.get('x-techno')!=='1'||!request.headers.get('content-type')?.startsWith('application/json'))return respond({error:'Requête refusée'},403);
  const origin=request.headers.get('origin');if(origin&&origin!==new URL(request.url).origin)return respond({error:'Origine refusée'},403);
  if(!secret||secret.length<32||!password||password.length<16)return respond({error:'Configuration administrateur nécessaire sur Netlify.'},503);
  const raw=await request.text();if(Buffer.byteLength(raw)>2_500_000)return respond({error:'Fichier trop volumineux.'},413);
  const b=JSON.parse(raw);const action=b.action;
  if(action==='adminLogin'){
   if(!eq(hash(secret,norm(b.code)),hash(secret,password)))throw err(401,'Code incorrect.');
   return respond({token:sign({role:'admin',exp:Date.now()+2*3600000}),role:'admin'});
  }
  const state=await get();
  if(action==='studentLogin'){
   const id=norm(b.identifier), code=norm(b.code).toLocaleLowerCase('fr');
   const c=state.classes.find(c=>c.name.toLocaleLowerCase('fr')===code);
   if(!c||!validId(id)||!c.ids.includes(id))throw err(401,'Identifiant ou code de classe incorrect.');
   return respond({token:sign({role:'student',classId:c.id,proof:idHash(c.id,id),exp:Date.now()+4*3600000}),role:'student',className:c.name,level:c.level});
  }
  const p=verify(request.headers.get('authorization')?.replace(/^Bearer /,''));if(!p)throw err(401,'Session expirée. Reconnectez-vous.');
  if(p.role==='student'){
   const c=state.classes.find(c=>c.id===p.classId&&c.ids.some(id=>eq(idHash(c.id,id),p.proof)));if(!c)throw err(401,'Accès retiré.');
   if(action==='list')return respond({activities:state.activities.filter(a=>allowed(a,c)).map(meta),className:c.name,level:c.level});
   if(action==='open'){const a=state.activities.find(a=>a.id===b.id&&allowed(a,c));if(!a)throw err(404,'Activité indisponible.');return respond({activity:a});}
   throw err(403,'Accès administrateur requis.');
  }
  if(p.role!=='admin')throw err(403,'Accès refusé.');
  if(action==='list')return respond({classes:state.classes,activities:state.activities.map(meta)});
  if(action==='open'){const a=state.activities.find(a=>a.id===b.id);if(!a)throw err(404,'Activité introuvable.');return respond({activity:a});}
  if(action==='saveClass'){
   const name=str(b.name,80),level=b.level,ids=[...new Set((Array.isArray(b.ids)?b.ids:[]).map(norm))];
   requireOk(name&&levels.slice(0,3).includes(level)&&ids.length<=500&&ids.every(validId),'Classe ou liste invalide (500 identifiants numériques maximum).');
   requireOk(!state.classes.some(c=>c.id!==b.id&&c.name.toLowerCase()===name.toLowerCase()),'Ce nom de classe existe déjà.');
   const old=state.classes.find(c=>c.id===b.id);const c={id:old?.id??randomUUID(),name,level,ids};state.classes=state.classes.filter(x=>x.id!==c.id).concat(c);
  }else if(action==='deleteClass'){
   state.classes=state.classes.filter(c=>c.id!==b.id);
   // Keep obsolete restriction IDs: never broaden a private activity by deleting a class.
  }else if(action==='saveActivity'){
   const old=state.activities.find(a=>a.id===b.id);const title=str(b.title),sequence=str(b.sequence),description=str(b.description,500),level=b.level;
   const html=typeof b.html==='string'&&b.html.length?b.html:old?.html;
   requireOk(title&&levels.includes(level)&&typeof html==='string'&&html.trim()&&Buffer.byteLength(html)<=1_500_000,'Titre, niveau ou fichier HTML invalide (1,5 Mo maximum).');
   const classes=[...new Set(Array.isArray(b.classes)?b.classes:[])];requireOk(classes.every(id=>state.classes.some(c=>c.id===id)),'Classe inconnue.');
   const a={id:old?.id??randomUUID(),title,sequence,description,level,classes,published:b.published===true,html};state.activities=state.activities.filter(x=>x.id!==a.id).concat(a);
  }else if(action==='deleteActivity'){state.activities=state.activities.filter(a=>a.id!==b.id);}
  else if(action==='backup')return respond({state});
  else throw err(400,'Action inconnue.');
  await save(state);return respond({ok:true});
 }catch(e){return respond({error:e.status?e.message:'Erreur de traitement. Vérifiez la configuration ou réessayez.'},e.status??500)}};
}
