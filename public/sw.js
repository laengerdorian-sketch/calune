const V='calune-6',CORE=['./','manifest.webmanifest','icon-192.png'];
self.addEventListener('install',e=>{self.skipWaiting();e.waitUntil(caches.open(V).then(c=>c.addAll(CORE)))});
self.addEventListener('activate',e=>e.waitUntil(caches.keys().then(k=>Promise.all(k.filter(x=>x!=V&&x!='calune-id').map(x=>caches.delete(x)))).then(()=>self.clients.claim())));
self.addEventListener('fetch',e=>{const u=new URL(e.request.url);if(e.request.method!='GET'||u.pathname.startsWith('/api/'))return;if(u.origin!=location.origin&&!/fonts\.(googleapis|gstatic)\.com$/.test(u.hostname))return;
e.respondWith(fetch(e.request).then(r=>{if(r.ok||r.type=='opaque'){const c=r.clone();e.waitUntil(caches.open(V).then(x=>x.put(e.request,c)))}return r}).catch(async()=>await caches.match(e.request,{ignoreSearch:true})||(e.request.mode=='navigate'?await caches.match('./'):null)||Response.error()))});
self.addEventListener('push',e=>e.waitUntil((async()=>{let k='';try{const id=await(await caches.match('/id')).text();k=(await(await fetch('/api/device/'+id)).json()).kind}catch{}
const[t,b]=k=='rappel'?['Câlune','C’est l’heure de votre petit rappel.']:k=='message'?['Câlune','Vous avez un nouveau message.']:k=='surprise'?['Câlune','Une surprise vous attend.']:k=='jeu'?['Câlune','C’est à vous de jouer.']:['Câlune','Quelqu’un pense à vous.'];return self.registration.showNotification(t,{body:b,icon:'icon-192.png',tag:k||'calune'})})()));
self.addEventListener('notificationclick',e=>{e.notification.close();e.waitUntil(self.clients.matchAll({type:'window'}).then(c=>c[0]?c[0].focus():self.clients.openWindow('/')))});
