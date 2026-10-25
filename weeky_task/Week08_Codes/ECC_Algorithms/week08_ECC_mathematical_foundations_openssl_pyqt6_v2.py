"""Week 08 — ECC Mathematical Foundations laboratory.
OpenSSL named-curve discovery and parameter inspection; Python prime-field group arithmetic.
Educational reversible message-to-point encoding, NOT hash-to-curve or production encryption.
Requires: pip install PyQt6; OpenSSL 3.x on PATH.
"""
from __future__ import annotations
import re, shutil, subprocess, sys
from pathlib import Path
from PyQt6.QtGui import QFont
from PyQt6.QtWidgets import (QApplication,QMainWindow,QWidget,QTabWidget,QVBoxLayout,QHBoxLayout,
 QFormLayout,QGroupBox,QLabel,QLineEdit,QPushButton,QTextEdit,QComboBox,QFileDialog,QMessageBox,QSpinBox)
PREFERRED=['prime256v1','secp384r1','secp521r1','secp256k1','secp224r1','secp192r1','brainpoolP256r1','brainpoolP384r1','brainpoolP512r1','SM2','sect163r2','sect233r1','sect283r1','sect409r1','sect571r1']
def hbytes(text):
    s=''.join(text.split()).replace(':','')
    if s.lower().startswith('0x'):s=s[2:]
    if len(s)%2:raise ValueError('Hexadecimal data must have an even number of digits')
    return bytes.fromhex(s)

def pretty(n):
    s=f'{n:x}';s=('0' if len(s)%2 else '')+s
    return '\n'.join(s[i:i+64] for i in range(0,len(s),64))

def write_data(path,data,fmt):
    if fmt=='Binary (.bin)':path.write_bytes(data)
    else:path.write_text('\n'.join(data.hex()[i:i+64] for i in range(0,len(data.hex()),64))+'\n',encoding='utf-8')

def read_data(path,fmt):
    return path.read_bytes() if fmt=='Binary (.bin)' else hbytes(path.read_text(encoding='utf-8'))

def add(P,Q,p,a):
    if P is None:return Q
    if Q is None:return P
    x,y=P;u,v=Q
    if x==u and (y+v)%p==0:return None
    if P==Q:
        if y%p==0:return None
        slope=(3*x*x+a)*pow(2*y,-1,p)%p
    else:slope=(v-y)*pow((u-x)%p,-1,p)%p
    rx=(slope*slope-x-u)%p
    return rx,(slope*(x-rx)-y)%p

def mul(k,P,p,a):
    if k<0:raise ValueError('Negative scalar')
    R=None
    while k:
        if k&1:R=add(R,P,p,a)
        P=add(P,P,p,a);k>>=1
    return R

def on_curve(P,p,a,b):
    return P is not None and 0<=P[0]<p and 0<=P[1]<p and (P[1]**2-P[0]**3-a*P[0]-b)%p==0

def encode(P,p,compressed=False):
    if P is None:raise ValueError('Cannot serialize point at infinity')
    L=(p.bit_length()+7)//8
    return (bytes([2+(P[1]&1)])+P[0].to_bytes(L,'big') if compressed else
            b'\x04'+P[0].to_bytes(L,'big')+P[1].to_bytes(L,'big'))

def decode(data,p,a,b):
    # OpenSSL-backed cryptography SEC1 decoder validates compressed and uncompressed encodings.
    # Use manual uncompressed parsing for generic explicit prime-field curves not exposed by cryptography.
    L=(p.bit_length()+7)//8
    if len(data)==1+2*L and data[0]==4:
        P=(int.from_bytes(data[1:1+L],'big'),int.from_bytes(data[1+L:],'big'))
    elif len(data)==1+L and data[0] in (2,3):
        x=int.from_bytes(data[1:],'big')
        if x>=p:raise ValueError('Point x outside field')
        rhs=(pow(x,3,p)+a*x+b)%p
        if rhs==0:y=0
        else:
            if pow(rhs,(p-1)//2,p)!=1:raise ValueError('Compressed point has no square root')
            if p%4==3:y=pow(rhs,(p+1)//4,p)
            else:
                q=p-1;s=0
                while q%2==0:q//=2;s+=1
                z=2
                while pow(z,(p-1)//2,p)!=p-1:z+=1
                c=pow(z,q,p);y=pow(rhs,(q+1)//2,p);t=pow(rhs,q,p);m=s
                while t!=1:
                    i=1;v=t*t%p
                    while i<m and v!=1:v=v*v%p;i+=1
                    if i==m:raise ValueError('Tonelli–Shanks failed')
                    u=pow(c,1<<(m-i-1),p);y=y*u%p;t=t*u*u%p;c=u*u%p;m=i
        if y%2!=data[0]%2:y=(-y)%p
        P=(x,y)
    else:raise ValueError('Expected SEC1 compressed or uncompressed EC point')
    if not on_curve(P,p,a,b):raise ValueError('Point fails curve equation')
    return P

# Educational reversible byte-to-point encoding, NOT a cryptographic hash-to-curve.
# Fixed x layout: 0x01 || length(2) || payload(padded) || counter(2).
# One short message per point; the counter searches for a valid point in <G>.
POINT_MAGIC = 0x01

def point_payload_capacity(p):
    return (p.bit_length()+7)//8 - 5

def encode_message_point(raw, params):
    p,a,b,G,n,h=params
    cap=point_payload_capacity(p)
    if cap < 1 or len(raw)>cap:
        raise ValueError(f'Plaintext length {len(raw)} exceeds {cap} bytes for this curve. Use a shorter message or ECIES for general data.')
    width=(p.bit_length()+7)//8
    prefix=bytes([POINT_MAGIC])+len(raw).to_bytes(2,'big')+raw.ljust(cap,b'\x00')
    for counter in range(65536):
        x=int.from_bytes(prefix+counter.to_bytes(2,'big'),'big')
        if x>=p:continue
        rhs=(pow(x,3,p)+a*x+b)%p
        if rhs==0:
            y=0
        elif pow(rhs,(p-1)//2,p)!=1:
            continue
        elif p%4==3:
            y=pow(rhs,(p+1)//4,p)
        else:
            # Reuse the existing SEC1 compressed-point square-root routine.
            try:
                return_point=decode(bytes([2])+x.to_bytes(width,'big'),p,a,b)
                y=return_point[1]
            except ValueError:
                continue
        if y&1:y=p-y
        P=(x,y)
        if mul(n,P,p,a) is None:
            return P,counter
    raise ValueError('No subgroup point found in 65536 attempts; try a different plaintext')

def decode_message_point(P,params):
    p,a,b,G,n,h=params
    if not on_curve(P,p,a,b) or mul(n,P,p,a) is not None:
        raise ValueError('Invalid point or point outside selected subgroup')
    width=(p.bit_length()+7)//8
    buf=P[0].to_bytes(width,'big')
    cap=point_payload_capacity(p)
    if buf[0]!=POINT_MAGIC:
        raise ValueError('Point is not encoded with the Week 8 reversible plaintext format')
    length=int.from_bytes(buf[1:3],'big')
    if length>cap:raise ValueError('Invalid embedded plaintext length')
    padded=buf[3:3+cap]
    if any(padded[length:]):raise ValueError('Invalid plaintext padding')
    counter=int.from_bytes(buf[-2:],'big')
    return padded[:length],counter


class Window(QMainWindow):
 def __init__(self):
  super().__init__();self.setWindowTitle('Week 08 — ECC Mathematical Foundations | OpenSSL + PyQt6');self.resize(1280,900)
  self.ssl=shutil.which('openssl') or 'openssl';self.cache={};self.last_point=None;self.last_bytes=None;self.last_curve=None
  self.tabs=QTabWidget();self.setCentralWidget(self.tabs)
  for title,method in [('1. OpenSSL',self.tab1),('2. Curves and Parameters',self.tab2),('3. Group and Subgroup',self.tab3),('4. ECC Arithmetic',self.tab4),('5. Scalar Multiplication',self.tab5),('6. Message to Point',self.tab6),('7. Point to Message',self.tab7)]:self.tabs.addTab(method(),title)
  self.safe(self.discover)
 def safe(self,fn):
  try:fn()
  except Exception as e:QMessageBox.critical(self,'ECC laboratory error',str(e))
 def run(self,*args):
  cmd=[self.path.text().strip() or 'openssl',*map(str,args)]
  cp=subprocess.run(cmd,capture_output=True)
  if cp.returncode:raise RuntimeError('OpenSSL command failed: '+' '.join(cmd)+'\n'+cp.stderr.decode(errors='replace'))
  return cp.stdout.decode(errors='replace')
 def page(self,description):
  w=QWidget();l=QVBoxLayout(w);t=QLabel(description);t.setWordWrap(True);l.addWidget(t);return w,l
 def form(self,l,title):
  b=QGroupBox(title);f=QFormLayout(b);l.addWidget(b);return f
 def btn(self,l,title,fn):
  b=QPushButton(title);b.clicked.connect(lambda:self.safe(fn));l.addWidget(b)
 def log(self,l):
  o=QTextEdit();o.setReadOnly(True);o.setFont(QFont('Consolas',11));l.addWidget(o);return o
 def entry(self,f,label,default=''):
  e=QLineEdit(default);f.addRow(label,e);return e
 def combo(self,f,label,items):
  c=QComboBox();c.addItems(items);f.addRow(label,c);return c
 def curve_name(self):return self.curves.currentText()
 def params(self):
  name=self.curve_name()
  if name not in self.cache:self.cache[name]=self.parse_curve(name)
  return self.cache[name]
 def parse_curve(self,name):
  t=self.run('ecparam','-name',name,'-param_enc','explicit','-text','-noout')
  if re.search(r'Field Type:\s*characteristic-two-field',t,re.I):raise ValueError('Binary-field curve: listed for study, but prime-field point formulas do not apply. Choose a prime-field curve.')
  if not re.search(r'Field Type:\s*prime-field',t,re.I):raise ValueError('This OpenSSL curve does not expose prime-field explicit parameters.')
  lines=t.splitlines()
  def integer(heading):
   ix=next((i for i,line in enumerate(lines) if re.match(r'^\s*'+heading+r'\s*:',line,re.I)),None)
   if ix is None:raise ValueError('Missing curve parameter '+heading)
   suffix=lines[ix].split(':',1)[1].strip()
   if suffix and re.fullmatch(r'(?:0x)?[0-9a-fA-F]+(?:\s*\(.*\))?',suffix):
    value=suffix.split()[0];return int(value,16) if value.lower().startswith('0x') or re.search(r'[a-fA-F]',value) else int(value,10)
   parts=[]
   for line in lines[ix+1:]:
    s=line.strip()
    if not s and not parts:continue
    if re.fullmatch(r'(?:[0-9a-fA-F]{2}:)*[0-9a-fA-F]{2}:?',s):parts.extend(re.findall(r'[0-9a-fA-F]{2}',s))
    elif parts:break
    else:raise ValueError('Unexpected parameter format for '+heading+': '+s)
   if not parts:raise ValueError('Missing bytes for '+heading)
   return int(''.join(parts),16)
  p=integer('Prime');a=integer('A')%p;b=integer('B')%p;n=integer('Order');h=integer('Cofactor')
  gi=next((i for i,line in enumerate(lines) if re.match(r'^\s*Generator\s*\(',line,re.I)),None)
  if gi is None:raise ValueError('Missing generator')
  octets=[]
  for line in lines[gi+1:]:
   s=line.strip()
   if not s and not octets:continue
   if re.fullmatch(r'(?:[0-9a-fA-F]{2}:)*[0-9a-fA-F]{2}:?',s):octets.extend(re.findall(r'[0-9a-fA-F]{2}',s))
   elif octets:break
   else:raise ValueError('Bad generator SEC1 encoding')
  G=decode(bytes.fromhex(''.join(octets)),p,a,b)
  if (4*pow(a,3,p)+27*pow(b,2,p))%p==0:raise ValueError('Singular curve')
  if mul(n,G,p,a) is not None:raise ValueError('Generator fails [n]G=O')
  return p,a,b,G,n,h
 def point(self,text):
  s=text.strip()
  if s.upper() in ('O','INF','INFINITY','∞'):return None
  p,a,b,_,n,h=self.params();P=decode(hbytes(s),p,a,b)
  return P
 def showpoint(self,P):
  if P is None:return 'O (point at infinity)'
  p,*_=self.params();return f'x = 0x{P[0]:x}\ny = 0x{P[1]:x}\nSEC1 uncompressed: {encode(P,p).hex()}\nSEC1 compressed: {encode(P,p,True).hex()}'
 def tab1(self):
  w,l=self.page('Configure the OpenSSL executable. Curve discovery uses openssl ecparam -list_curves.');f=self.form(l,'OpenSSL executable');self.path=self.entry(f,'Executable:',self.ssl)
  self.btn(l,'Test OpenSSL',lambda:self.o1.setPlainText(self.run('version','-a')+'\n'+self.run('list','-providers')));self.o1=self.log(l);return w
 def tab2(self):
  w,l=self.page('Explore all curves listed by OpenSSL; explicit prime-field parameters p,a,b,G,n,h, field order N=n·h and equation. Binary-field curves are discovery-only.');f=self.form(l,'Named curves');self.curves=QComboBox();f.addRow('Curve:',self.curves)
  self.btn(l,'Refresh OpenSSL Curve List',self.discover);self.btn(l,'Inspect and Validate Parameters',self.inspect);self.o2=self.log(l);return w
 def discover(self):
  found={}
  for line in self.run('ecparam','-list_curves').splitlines():
   m=re.match(r'^\s*(\S+)\s*:\s*(.*)$',line)
   if m:found[m.group(1)]=m.group(2)
  if not found:raise ValueError('No curves discovered')
  old=self.curves.currentText();self.curves.clear()
  for name in [n for n in PREFERRED if n in found]+sorted(set(found)-set(PREFERRED)):self.curves.addItem(name,found[name])
  self.curves.setCurrentText(old if old in found else ('prime256v1' if 'prime256v1' in found else next(iter(found))))
  self.o2.setPlainText(f'{len(found)} OpenSSL named curves discovered.\nSelect a curve and inspect it.\nLegacy curves may be disabled by provider policy.')
 def inspect_binary(self,name):
  t=self.run('ecparam','-name',name,'-param_enc','explicit','-text','-noout')
  lines=t.splitlines()
  def field(label):
   i=next((i for i,v in enumerate(lines) if re.match(r'^\s*'+re.escape(label)+r'\s*:',v,re.I)),None)
   if i is None:return '(not reported)'
   v=lines[i].split(':',1)[1].strip()
   if v:return v
   octets=[]
   for line in lines[i+1:]:
    z=line.strip()
    if re.fullmatch(r'(?:[0-9a-fA-F]{2}:)*[0-9a-fA-F]{2}:?',z):octets.extend(re.findall(r'[0-9a-fA-F]{2}',z))
    elif octets:break
    elif z:break
   return '0x'+''.join(octets) if octets else '(not reported)'
  polynomial=field('Polynomial')
  nstr=field('Order'); hstr=field('Cofactor')
  def numeric(v):
   m=re.match(r'^([0-9]+)\s*\(0x[0-9a-fA-F]+\)$',v)
   if m:return int(m.group(1))
   if v.startswith('0x'):return int(v,16)
   if v.isdigit():return int(v)
   return None
  n=numeric(nstr);h=numeric(hstr)
  poly=numeric(polynomial)
  m=poly.bit_length()-1 if poly else None
  gen=field('Generator (uncompressed)')
  # OpenSSL reports EC-Parameters (570 bit) for sect571k1: use polynomial degree, not header.
  desc=['Curve: '+name,'Field: binary GF(2^m)','Basis: '+field('Basis Type'),
        'Reduction polynomial f(t): '+polynomial,
        'Field degree m: '+str(m),'Curve model: y² + xy = x³ + ax² + b over GF(2^m)',
        'A: '+field('A'),'B: '+field('B'),
        'Generator SEC1 (HEX): '+gen,'Subgroup order n: '+nstr,'Cofactor h: '+hstr]
  if m is not None and n is not None and h is not None:
   q=1<<m;N=n*h
   desc += ['Full group order #E(GF(2^m)) = n*h: '+str(N),
            'Hasse bound check: '+str((N-q-1)**2<=4*q)]
  desc += ['','Arithmetic tabs 3–7 implement prime-field short Weierstrass formulas only.',
           'Binary-field point arithmetic requires polynomial-basis GF(2^m) operations and',
           'the characteristic-two group law; these are not implemented in this version.',
           'OpenSSL parameter output is displayed for study, not independently verified here.']
  self.o2.setPlainText('\n'.join(desc))
 def inspect(self):
  name=self.curve_name()
  text=self.run('ecparam','-name',name,'-param_enc','explicit','-text','-noout')
  if re.search(r'Field Type:\s*characteristic-two-field',text,re.I):
   self.inspect_binary(name);return
  p,a,b,G,n,h=self.params();N=n*h
  self.o2.setPlainText(f'Curve: {self.curve_name()}\nEquation: y² = x³ + ax + b (mod p)\nField: F_p; p bits={p.bit_length()}\np (HEX):\n{pretty(p)}\na (HEX):\n{pretty(a)}\nb (HEX):\n{pretty(b)}\n\nG:\n{self.showpoint(G)}\n\nn (subgroup order):\n{pretty(n)}\nh (cofactor): {h}\nN=#E(F_p)=n*h:\n{pretty(N)}\nHasse check |N-(p+1)| <= 2 sqrt(p): {abs(N-p-1)**2 <= 4*p}\nDiscriminant nonzero: {(4*a**3+27*b*b)%p!=0}\nG on curve: {on_curve(G,p,a,b)}\n[n]G=O: {mul(n,G,p,a) is None}')
 def tab3(self):
  w,l=self.page('Full group E(F_p) has N=n·h points; G generates <G> of order n. Compare subgroup membership and Hasse bound.');f=self.form(l,'Point and group');self.group_point=self.entry(f,'SEC1 point HEX or O:','');self.btn(l,'Use generator G',lambda:self.group_point.setText(encode(self.params()[3],self.params()[0]).hex()));self.btn(l,'Check Group / Subgroup Membership',self.groupcheck);self.o3=self.log(l);return w
 def groupcheck(self):
  p,a,b,G,n,h=self.params();P=self.point(self.group_point.text());N=n*h
  self.o3.setPlainText(f'Full curve group E(F_p): N={N}\nGenerated subgroup <G>: n={n}\nCofactor h={h}\nPoint on curve: {P is None or on_curve(P,p,a,b)}\nPoint in <G> ([n]P=O): {mul(n,P,p,a) is None}\nPoint P:\n{self.showpoint(P)}\n\nNOTE: [n]P=O is a sufficient subgroup test when n is prime and G has order n. For general composite n, it tests n-torsion, not necessarily membership in <G>.')
 def tab4(self):
  w,l=self.page('Compute P+Q, P−Q, −P, 2P and check group laws. Inputs are SEC1 compressed/uncompressed HEX or O.');f=self.form(l,'Operands');self.P=self.entry(f,'P:');self.Q=self.entry(f,'Q:');self.op=self.combo(f,'Operation:',['P + Q','P - Q','-P','2P','P + O','P + (-P)']);self.btn(l,'Set P = G',lambda:self.P.setText(encode(self.params()[3],self.params()[0]).hex()));self.btn(l,'Set Q = G',lambda:self.Q.setText(encode(self.params()[3],self.params()[0]).hex()));self.btn(l,'Calculate',self.arithmetic);self.o4=self.log(l);return w
 def arithmetic(self):
  p,a,b,G,n,h=self.params();P=self.point(self.P.text());mode=self.op.currentText();Q=self.point(self.Q.text()) if mode in ('P + Q','P - Q') else None
  neg=lambda T:None if T is None else (T[0],(-T[1])%p)
  R={'P + Q':lambda:add(P,Q,p,a),'P - Q':lambda:add(P,neg(Q),p,a),'-P':lambda:neg(P),'2P':lambda:add(P,P,p,a),'P + O':lambda:add(P,None,p,a),'P + (-P)':lambda:add(P,neg(P),p,a)}[mode]()
  self.o4.setPlainText(f'Operation: {mode}\n\nResult:\n{self.showpoint(R)}\n\nGroup law: O is identity, −P is inverse.\nIf P ≠ ±Q: λ=(yQ−yP)/(xQ−xP) mod p.\nIf P=Q: λ=(3xP²+a)/(2yP) mod p.\nxR=λ²−xP−xQ mod p; yR=λ(xP−xR)−yP mod p.')
 def tab5(self):
  w,l=self.page('Scalar multiplication [k]P via double-and-add. Explore k=0, k=n, k=n+1 and subgroup cycles.');f=self.form(l,'Scalar multiplication');self.scalar_point=self.entry(f,'P (SEC1 HEX or O):');self.scalar=self.entry(f,'k (decimal or 0xHEX):','2');self.btn(l,'Set P = G',lambda:self.scalar_point.setText(encode(self.params()[3],self.params()[0]).hex()));self.btn(l,'Compute [k]P',self.scalarcalc);self.o5=self.log(l);return w
 def scalarcalc(self):
  p,a,b,G,n,h=self.params();P=self.point(self.scalar_point.text());k=int(self.scalar.text(),0) if self.scalar.text().strip().lower().startswith('0x') else int(self.scalar.text());R=mul(abs(k),P,p,a)
  if k<0 and R is not None:R=(R[0],(-R[1])%p)
  self.o5.setPlainText(f'k={k}\n[k]P:\n{self.showpoint(R)}\n\nFor G: [n]G=O: {mul(n,G,p,a) is None}\nDouble-and-add complexity: O(log |k|) group operations.')
 def tab6(self):
  w,l=self.page('Reversible educational try-and-increment mapping. Layout x = 01 || length(2 bytes) || message(padded) || counter(2 bytes). Only short messages; not RFC hash-to-curve.');f=self.form(l,'Plaintext');self.msg_fmt=self.combo(f,'Input:',['UTF-8 text','HEX bytes']);self.message=self.entry(f,'Message:','Hello ECC');self.btn(l,'Encode Message to Curve Point',self.mapmsg);self.btn(l,'Copy Encoded Point to Arithmetic P',self.copy_encoded_to_arithmetic);self.o6=self.log(l);return w
 def copy_encoded_to_arithmetic(self):
  if self.last_point is None:
   raise ValueError('Encode a message in Tab 6 first')
  if self.last_curve != self.curve_name():
   raise ValueError(f'Encoded point belongs to {self.last_curve}; select that curve before transferring')
  self.P.setText(encode(self.last_point,self.params()[0]).hex())
  self.tabs.setCurrentIndex(3)
 def mapmsg(self):
  raw=self.message.text().encode('utf-8') if self.msg_fmt.currentIndex()==0 else hbytes(self.message.text());params=self.params();P,counter=encode_message_point(raw,params);decoded,_=decode_message_point(P,params)
  if decoded!=raw:raise ValueError('Round-trip mismatch')
  self.last_point=P;self.last_bytes=raw;self.last_curve=self.curve_name();self.o6.setPlainText(f'Input length: {len(raw)} bytes; maximum {point_payload_capacity(params[0])} bytes\nMessage HEX: {raw.hex()}\nSearch counter: {counter}\nEncoded M:\n{self.showpoint(P)}\n[n]M=O: {mul(params[4],P,params[0],params[1]) is None}\nReversible decode: PASS\n\nDo not use this educational mapping for secure encryption or general hash-to-curve.')
 def tab7(self):
  w,l=self.page('Recover plaintext from a point produced by Tab 6. SEC1 HEX may be pasted or transferred from the encoder.');f=self.form(l,'Encoded point');self.decode_point=self.entry(f,'SEC1 point HEX:');self.btn(l,'Use Point from Tab 6',self.transfer);self.btn(l,'Decode Point to Plaintext',self.unmap);self.o7=self.log(l);return w
 def transfer(self):
  if self.last_point is None:raise ValueError('Encode a message first')
  if self.last_curve != self.curve_name():raise ValueError(f'Encoded point belongs to {self.last_curve}; select that curve before transferring')
  self.decode_point.setText(encode(self.last_point,self.params()[0]).hex())
 def unmap(self):
  P=self.point(self.decode_point.text());raw,counter=decode_message_point(P,self.params())
  try:s=raw.decode('utf-8')
  except UnicodeDecodeError:s='(not valid UTF-8)'
  self.o7.setPlainText(f'Point:\n{self.showpoint(P)}\n\nRecovered counter: {counter}\nRecovered bytes: {len(raw)}\nPlaintext HEX: {raw.hex()}\nPlaintext UTF-8: {s}')

def main():
 app=QApplication(sys.argv);app.setFont(QFont('Arial',14));w=Window();w.show();sys.exit(app.exec())
if __name__=='__main__':main()
