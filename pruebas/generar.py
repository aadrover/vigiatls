"""Crea certificados, listas de revocados y respuestas OCSP de laboratorio en la carpeta actual."""
import datetime as D
from cryptography import x509
from cryptography.x509.oid import NameOID as N
from cryptography.hazmat.primitives import hashes, serialization as S
from cryptography.hazmat.primitives.asymmetric import rsa, ec
now=D.datetime.now(D.timezone.utc)
nm=lambda c:x509.Name([x509.NameAttribute(N.ORGANIZATION_NAME,'Lab'),x509.NameAttribute(N.COMMON_NAME,c)])
R=lambda b=2048:rsa.generate_private_key(65537,b); E=lambda c:ec.generate_private_key(c)
def mk(cn,key,iss,ikey,a,b,ca=False,sans=None):
    x=x509.CertificateBuilder().subject_name(nm(cn)).issuer_name(nm(iss)).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now+D.timedelta(days=a)).not_valid_after(now+D.timedelta(days=b,hours=1)).add_extension(x509.BasicConstraints(ca,None),True)
    if sans: x=x.add_extension(x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]),False)
    return x.sign(ikey,hashes.SHA256())
P=lambda *c:b''.join(i.public_bytes(S.Encoding.PEM) for i in c)
def w(n,k,*c):
    open(n+'.crt','wb').write(P(*c)); open(n+'.key','wb').write(k.private_bytes(S.Encoding.PEM,S.PrivateFormat.PKCS8,S.NoEncryption()))
rk=R();root=mk('Raiz',rk,'Raiz',rk,-900,3000,True)
ik=R();inter=mk('Inter RSA',ik,'Raiz',rk,-900,2000,True)
pk=E(ec.SECP256R1());p256=mk('Inter P256',pk,'Raiz',rk,-900,2000,True)
qk=E(ec.SECP256R1());rootp=mk('Raiz P256',qk,'Raiz P256',qk,-900,3000,True)
jk=E(ec.SECP384R1());i384=mk('Inter 384',jk,'Raiz P256',qk,-900,2000,True)
open('ca.pem','wb').write(P(root,rootp))
H=['web.ejemplo.com']
def leaf(n,a,b,i='Inter RSA',ik_=ik,ic=inter,s=H,k=None):
    k=k or R(); c=mk(H[0],k,i,ik_,a,b,sans=s); w(n,k,*([c]+([ic] if ic else [])))
leaf('bueno',-30,60);leaf('caducado',-100,-5);leaf('pronto',-80,10)
leaf('comodin',-30,60,s=['*.ejemplo.com']);leaf('nombre',-30,60,s=['otra.com','*.web.ejemplo.com']);leaf('sincadena',-30,60,ic=None)
leaf('p256largo',-10,180,'Inter P256',pk,p256);leaf('p256corto',-30,60,'Inter P256',pk,p256);leaf('raizp256',-10,180,'Inter 384',jk,i384)
leaf('debil',-30,60,k=R(1024))
k=R();w('auto',k,mk(H[0],k,H[0],k,-30,300,sans=H))
e=lambda:ec.generate_private_key(ec.SECP256R1())
leaf('ec_p256largo',-10,180,'Inter P256',pk,p256,k=e());leaf('ec_p256corto',-30,60,'Inter P256',pk,p256,k=e());leaf('ec_caducado',-90,-3,k=e());leaf('ec_bueno',-30,60,k=e())

# ---------- Revocacion ----------
import json
from cryptography.x509 import ocsp
from cryptography.x509.oid import ExtendedKeyUsageOID as X, AuthorityInformationAccessOID as I
H=['web.ejemplo.com']; U='http://crl.lab.com/a.crl'; O='http://ocsp.lab.com/'
rk=R();root=mk('Raiz',rk,'Raiz',rk,-900,3000,True); open('ca2.pem','wb').write(P(root))
def ca(k): return k,mk('Inter',k,'Raiz',rk,-900,2000,True)
D_=S.Encoding.DER
def leaf(k,ik,crl=True,oc=False):
    b=x509.CertificateBuilder().subject_name(nm('web')).issuer_name(nm('Inter')).public_key(k.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-D.timedelta(days=9)).not_valid_after(now+D.timedelta(days=80)).add_extension(x509.BasicConstraints(False,None),True).add_extension(x509.SubjectAlternativeName([x509.DNSName(H[0])]),False)
    if crl:b=b.add_extension(x509.CRLDistributionPoints([x509.DistributionPoint([x509.UniformResourceIdentifier(U)],None,None,None)]),False)
    if oc:b=b.add_extension(x509.AuthorityInformationAccess([x509.AccessDescription(I.OCSP,x509.UniformResourceIdentifier(O))]),False)
    return b.sign(ik,hashes.SHA256())
def crl(ik,serials,a=-1,z=5,idp=None,h=hashes.SHA256()):
    b=x509.CertificateRevocationListBuilder().issuer_name(nm('Inter')).last_update(now+D.timedelta(days=a)).next_update(now+D.timedelta(days=z)).add_extension(x509.CRLNumber(1),False)
    if idp:b=b.add_extension(x509.IssuingDistributionPoint([x509.UniformResourceIdentifier(idp)],None,False,False,None,False,False),True)
    for s in serials:b=b.add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(s).revocation_date(now-D.timedelta(days=4)).add_extension(x509.CRLReason(x509.ReasonFlags.key_compromise),False).build())
    return b.sign(ik,h).public_bytes(D_)
def oc(c,ic,ik,st,resp=None,rkey=None,z=3,nonce=0):
    b=ocsp.OCSPResponseBuilder().add_response(c,ic,hashes.SHA1(),st,now-D.timedelta(days=1),now+D.timedelta(days=z),(now-D.timedelta(days=4)) if st==ocsp.OCSPCertStatus.REVOKED else None,None).responder_id(ocsp.OCSPResponderEncoding.HASH,resp or ic)
    if resp:b=b.certificates([resp])
    return b.sign(rkey or ik,hashes.SHA256()).public_bytes(D_)
def deleg(ik,eku):
    k=R();b=x509.CertificateBuilder().subject_name(nm('OCSP')).issuer_name(nm('Inter')).public_key(k.public_key()).serial_number(77).not_valid_before(now-D.timedelta(days=1)).not_valid_after(now+D.timedelta(days=9))
    if eku:b=b.add_extension(x509.ExtendedKeyUsage([X.OCSP_SIGNING]),False)
    return k,b.sign(ik,hashes.SHA256())
G,V=ocsp.OCSPCertStatus.GOOD,ocsp.OCSPCertStatus.REVOKED
out=[]
def caso(n,esp,c,ic,crlb=None,ocb=None):
    open(f'r_{n}.pem','wb').write(P(c,ic)); 
    for e,b in(('crl',crlb),('ocsp',ocb)):
        if b is not None:open(f'r_{n}.{e}','wb').write(b)
    out.append([n,esp])
ik,ic=ca(R());ek,ec_=ca(E(ec.SECP384R1()));mk_=R()
import random
mil=[x509.random_serial_number() for _ in range(3000)]
c=leaf(R(),ik)
caso('crl_vigente','vigente',c,ic,crl(ik,mil)); caso('crl_revocado','revocado',c,ic,crl(ik,mil+[c.serial_number]))
caso('crl_vacia','vigente',c,ic,crl(ik,[])); caso('crl_caducada','fallo',c,ic,crl(ik,[],-9,-2))
caso('crl_firma_falsa','fallo',c,ic,crl(mk_,[])); caso('crl_otro_trozo','fallo',c,ic,crl(ik,[],idp='http://crl.lab.com/b.crl'))
caso('crl_su_trozo','vigente',c,ic,crl(ik,mil,idp=U)); caso('crl_cortada','fallo',c,ic,crl(ik,mil)[:5000]); caso('crl_html','fallo',c,ic,b'<html>404</html>')
b=bytearray(crl(ik,[c.serial_number]));p=b.find(c.serial_number.to_bytes(20,'big').lstrip(b'\0'));b[p+3]^=1;caso('crl_manipulada','fallo',c,ic,bytes(b))
c=leaf(E(ec.SECP256R1()),ek); caso('ec384_revocado','revocado',c,ec_,crl(ek,[c.serial_number],h=hashes.SHA384()))
c=leaf(R(),ik,False,True); caso('ocsp_vigente','vigente',c,ic,None,oc(c,ic,ik,G)); caso('ocsp_revocado','revocado',c,ic,None,oc(c,ic,ik,V))
k,d=deleg(ik,True); caso('ocsp_delegado','revocado',c,ic,None,oc(c,ic,ik,V,d,k)); k,d=deleg(ik,False); caso('ocsp_delegado_sin_permiso','fallo',c,ic,None,oc(c,ic,ik,G,d,k))
z=bytearray(oc(c,ic,ik,G));z[-9]^=1;caso('ocsp_firma_falsa','fallo',c,ic,None,bytes(z)); caso('ocsp_caducado','fallo',c,ic,None,oc(c,ic,ik,G,z=-0.5)); c2=leaf(R(),ik,False,True); caso('ocsp_de_otro','fallo',c,ic,None,oc(c2,ic,ik,G))
c=leaf(R(),ik,True,True); caso('crl_falla_ocsp_responde','revocado',c,ic,None,oc(c,ic,ik,V))
c=leaf(R(),ik,False,False); caso('sin_datos','sin_datos',c,ic)
c=leaf(R(),mk_); caso('cadena_falsa','fallo',c,ic,crl(ik,[]))
c=leaf(R(),ik); caso('grande','vigente',c,ic,crl(ik,[x509.random_serial_number() for _ in range(60000)]))
json.dump(out,open('casos.json','w'))
