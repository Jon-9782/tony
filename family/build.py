"""Builds app.enc: ../day/index.html with the family settings, encrypted.
Usage: MYDAY_KEY=<base64 key> python3 build.py   (the key is kept in the My Day Family database, never in this repo)"""
import os,base64
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
here=os.path.dirname(os.path.abspath(__file__))
s=open(os.path.join(here,'..','day','index.html'),encoding='utf-8').read()
cfg="<script>window.MYDAY_CFG={name:'',place:'',lat:null,lon:null,kid:'',welcome:true,key:'myfam:',skey:'myfamSettings',app:'myfam'}</script>\n"
i=s.rindex('<script>');s=s[:i]+cfg+s[i:]
iv=os.urandom(12);open(os.path.join(here,'app.enc'),'wb').write(iv+AESGCM(base64.b64decode(os.environ['MYDAY_KEY'])).encrypt(iv,s.encode(),None))
print('built',len(s))
