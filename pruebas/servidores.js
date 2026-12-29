// Servidores TLS locales, buenos y defectuosos, en los puertos 9100 en adelante.
const tls=require('tls'),net=require('net'),fs=require('fs');let p=9100;
const m=(n,x={})=>{const s=tls.createServer({key:fs.readFileSync(n+'.key'),cert:fs.readFileSync(n+'.crt'),ecdhCurve:'X25519MLKEM768:X25519:P-256',ciphers:'DEFAULT:@SECLEVEL=0',...x},c=>c.on('error',()=>{}));s.on('tlsClientError',()=>{});s.listen(p++)};
['bueno','caducado','pronto','comodin','nombre','sincadena','p256largo','p256corto','raizp256','debil','auto'].forEach(n=>m(n));
m('bueno',{minVersion:'TLSv1',maxVersion:'TLSv1.2',ecdhCurve:'X25519'});m('bueno',{ecdhCurve:'X25519'});
const d=(a,b)=>m(a,{key:[a,b].map(n=>fs.readFileSync(n+'.key')),cert:[a,b].map(n=>fs.readFileSync(n+'.crt'))});
d('bueno','ec_p256largo');d('bueno','ec_p256corto');d('bueno','ec_caducado');d('bueno','ec_bueno');m('ec_bueno');
net.createServer(c=>{c.on('error',()=>{});c.end('hola')}).listen(p++);
// Responde byte a byte para intentar retener la conexion. Se rinde a los 6 segundos para que la prueba siempre acabe.
net.createServer(c=>{c.on('error',()=>{});c.write(Buffer.from([0x16,3,3,0xff,0xff]));const g=setInterval(()=>c.write('\0'),100);setTimeout(()=>c.end(),6000);c.on('close',()=>clearInterval(g))}).listen(9130);

console.log('listos');
