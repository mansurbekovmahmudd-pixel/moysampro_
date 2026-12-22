const http=require('http'),fs=require('fs'),path=require('path'),crypto=require('crypto');
const PASS=process.env.ADMIN_PASSWORD,USER=process.env.ADMIN_LOGIN;
if(!USER||!PASS||PASS.length<8){console.error('ADMIN_LOGIN va ADMIN_PASSWORD (kamida 8 belgi) kiriting');process.exit(1)}
const DATA=process.env.DATA_DIR||path.join(__dirname,'data'),UP=path.join(DATA,'uploads'),DB=path.join(DATA,'db.json');
fs.mkdirSync(UP,{recursive:true});
let db=fs.existsSync(DB)?JSON.parse(fs.readFileSync(DB)):{phone:'+998 90 000 00 00',products:[]};
const save=()=>{fs.writeFileSync(DB+'.tmp',JSON.stringify(db));fs.renameSync(DB+'.tmp',DB)};
const sessions=new Map(),fails=new Map();
const send=(res,code,body,h={})=>{res.writeHead(code,{'Content-Type':'application/json','Cache-Control':'no-store',...h});res.end(JSON.stringify(body))};
const cookie=r=>(/(?:^|; )sid=([a-f0-9]+)/.exec(r.headers.cookie||'')||[])[1];
const authed=r=>sessions.get(cookie(r))>Date.now();
const body=(req,max)=>new Promise((ok,no)=>{let n=0,c=[];req.on('data',d=>{n+=d.length;if(n>max){no(Error('Hajm juda katta'));req.destroy()}else c.push(d)});req.on('end',()=>{try{ok(JSON.parse(Buffer.concat(c)||'{}'))}catch{no(Error('Noto‘g‘ri so‘rov'))}})});
const drop=f=>fs.rm(path.join(UP,f),{force:true},()=>{});
function product(b,old){
  const name=String(b.name||'').trim().slice(0,120),price=Number(b.price),specs=String(b.specs||'').trim().slice(0,8000);
  if(!name||!Number.isSafeInteger(price)||price<0)throw Error('Nom va narxni to‘g‘ri kiriting');
  if(!Array.isArray(b.photos)||b.photos.length>20)throw Error('Ko‘pi bilan 20 ta rasm');
  const fresh=[];
  const photos=b.photos.map(p=>{
    if(old?.photos.includes(p))return p;
    const m=/^data:image\/jpeg;base64,(.+)$/.exec(p),buf=m&&Buffer.from(m[1],'base64');
    if(!buf||buf[0]!==255||buf[1]!==216||buf.length>3e6)throw Error('Rasm yaroqsiz');
    const f=crypto.randomBytes(12).toString('hex')+'.jpg';fresh.push([f,buf]);return f});
  fresh.forEach(([f,buf])=>fs.writeFileSync(path.join(UP,f),buf));
  old?.photos.filter(f=>!photos.includes(f)).forEach(drop);
  return{id:old?.id||crypto.randomUUID(),name,price,specs,photos,published:!!b.published};
}
async function api(req,res,url){
  const m=req.method;
  if(m==='GET'&&url==='/api/public')return send(res,200,{phone:db.phone,products:db.products.filter(p=>p.published)});
  if(m!=='GET'&&req.headers['x-requested-with']!=='sam')return send(res,403,{error:'Taqiqlangan'});
  if(m==='POST'&&url==='/api/login'){
    const ip=req.socket.remoteAddress,f=fails.get(ip);
    if(f&&f.n>=8&&f.until>Date.now())return send(res,429,{error:'15 daqiqadan so‘ng urinib ko‘ring'});
    const h=s=>crypto.createHash('sha256').update(String(s)).digest();
    const b=await body(req,1e4),okU=crypto.timingSafeEqual(h(b.login),h(USER)),okP=crypto.timingSafeEqual(h(b.password),h(PASS));
    if(!(okU&&okP)){
      fails.set(ip,{n:f&&f.until>Date.now()?f.n+1:1,until:Date.now()+9e5});return send(res,401,{error:'Login yoki parol noto‘g‘ri'})}
    const sid=crypto.randomBytes(32).toString('hex');sessions.set(sid,Date.now()+288e5);
    const secure=req.headers['x-forwarded-proto']==='https'?'; Secure':'';
    return send(res,200,{ok:1},{'Set-Cookie':`sid=${sid}; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800${secure}`})}
  if(!authed(req))return send(res,401,{error:'Kirish talab qilinadi'});
  if(m==='POST'&&url==='/api/logout'){sessions.delete(cookie(req));return send(res,200,{ok:1})}
  if(m==='GET'&&url==='/api/admin')return send(res,200,db);
  if(m==='PUT'&&url==='/api/phone'){const p=String((await body(req,1e3)).phone||'').trim();
    if(!/^\+?[\d ()-]{7,20}$/.test(p))throw Error('Raqam noto‘g‘ri');db.phone=p;save();return send(res,200,{ok:1})}
  const id=url.split('/')[3],i=db.products.findIndex(p=>p.id===id);
  if(m==='POST'&&url==='/api/products'){db.products.unshift(product(await body(req,4e7)));save();return send(res,200,{ok:1})}
  if(url.startsWith('/api/products/')&&i>-1){
    if(m==='PUT'){const b=await body(req,4e7),j=db.products.findIndex(p=>p.id===id);if(j<0)throw Error('Topilmadi');db.products[j]=product(b,db.products[j]);save();return send(res,200,{ok:1})}
    if(m==='DELETE'){db.products.splice(i,1)[0].photos.forEach(drop);save();return send(res,200,{ok:1})}}
  send(res,404,{error:'Topilmadi'});
}
const pages={'/':['index.html','text/html'],'/admin':['admin.html','text/html'],'/style.css':['style.css','text/css']};
http.createServer(async(req,res)=>{
  res.setHeader('X-Content-Type-Options','nosniff');res.setHeader('X-Frame-Options','DENY');
  const url=req.url.split('?')[0];
  try{
    if(url.startsWith('/api/'))return await api(req,res,url);
    const img=/^\/uploads\/([a-f0-9]{24}\.jpg)$/.exec(url);
    if(img){const p=db.products.find(p=>p.photos.includes(img[1]));
      if(p&&(p.published||authed(req))){res.writeHead(200,{'Content-Type':'image/jpeg','Cache-Control':p.published?'public,max-age=86400':'no-store'});return fs.createReadStream(path.join(UP,img[1])).pipe(res)}}
    const pg=pages[url];
    if(pg){res.writeHead(200,{'Content-Type':pg[1]+';charset=utf-8'});return res.end(fs.readFileSync(path.join(__dirname,pg[0])))}
    send(res,404,{error:'Topilmadi'});
  }catch(e){if(!res.headersSent)send(res,400,{error:e.message})}
}).listen(process.env.PORT||3000,()=>console.log('http://localhost:'+(process.env.PORT||3000)));
