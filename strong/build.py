"""Strong & Nourished (Amy's wellness app). The app itself is kept only as app.enc, encrypted with the
same key as the My Day family app (held in the My Day Family database, never in this repo).
Build:    MYDAY_KEY=<base64 key> python3 build.py path/to/source/index.html
Recover:  MYDAY_KEY=<base64 key> python3 build.py --decrypt > index.html   (the settings script near the end is added by the build)"""
import os,sys,base64
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
here=os.path.dirname(os.path.abspath(__file__));key=AESGCM(base64.b64decode(os.environ['MYDAY_KEY']));enc=os.path.join(here,'app.enc')
if sys.argv[1]=='--decrypt':
    b=open(enc,'rb').read();sys.stdout.write(key.decrypt(b[:12],b[12:],None).decode())
else:
    s=open(sys.argv[1],encoding='utf-8').read();cfg="<script>window.SN_CFG={name:'Amy',key:'sn:'}</script>\n"
    assert 'SN_CFG={' not in s;i=s.rindex('<script>');s=s[:i]+cfg+s[i:]
    iv=os.urandom(12);open(enc,'wb').write(iv+key.encrypt(iv,s.encode(),None));print('built',len(s))
