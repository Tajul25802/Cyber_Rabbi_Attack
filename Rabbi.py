import subprocess, socket, ssl, requests, json, time
from urllib.parse import urlparse

# Colors
G="\033[92m"; C="\033[96m"; Y="\033[93m"; R="\033[91m"; W="\033[0m"

def banner():
    print(G+r"""
 
██████╗░░█████╗░██████╗░██████╗░██╗
██╔══██╗██╔══██╗██╔══██╗██╔══██╗██║
██████╔╝███████║██████╦╝██████╦╝██║
██╔══██╗██╔══██║██╔══██╗██╔══██╗██║
██║░░██║██║░░██║██████╦╝██████╦╝██║
╚═╝░░╚═╝╚═╝░░╚═╝╚═════╝░╚═════╝░╚═╝
      CYBER RABBI| Website Analyzer
      CYBER RABBI
"""+W)

def clean(t):
    if "://" in t:
        t = urlparse(t).netloc
    return t.split("/")[0]

def run(cmd):
    try:
        return subprocess.check_output(cmd, shell=True, stderr=subprocess.STDOUT, text=True)
    except subprocess.CalledProcessError as e:
        return e.output

def section(title, explain):
    print(C+f"\n[ {title} ]"+W)
    print(C+"-"*60+W)
    print(Y+explain+W)

def geo(ip):
    try:
        return requests.get("https://ipwho.is/"+ip,timeout=6).json()
    except:
        return {}

def dns(h):
    rec={}
    for r in ["A","AAAA","MX","NS","TXT","SOA"]:
        rec[r]=run(f"dig {h} {r} +short")
    return rec

def ports(h):
    common=[21,22,25,53,80,110,143,443,3306,3389,8080]
    res={}
    for p in common:
        s=socket.socket(); s.settimeout(1)
        try:
            s.connect((h,p)); res[p]="OPEN"
        except:
            res[p]="closed"
        s.close()
    return res

def ssl_info(h):
    try:
        ctx=ssl.create_default_context()
        with socket.create_connection((h,443),timeout=5) as s:
            with ctx.wrap_socket(s,server_hostname=h) as ss:
                return ss.getpeercert()
    except Exception as e:
        return str(e)

def http(h):
    try:
        r=requests.get("https://"+h,timeout=8,allow_redirects=True)
        return r
    except Exception as e:
        return str(e)

def main():
    banner()
    raw=input(C+"Enter domain/IP: "+W)
    h=clean(raw)
    ip=socket.gethostbyname(h)

    section("TARGET", "Scanned host and resolved IP address")
    print(G+h+W+" -> "+G+ip+W)

    section("GEO LOCATION", "Physical location and ISP of server")
    print(json.dumps(geo(ip),indent=2))

    section("DNS RECORDS", "MX = mail servers (Gmail, Outlook etc.)")
    for k,v in dns(h).items():
        print(G+k+":"+W); print(v)

    section("WHOIS", "Domain ownership information")
    print(run(f"whois {h}"))

    section("HTTP / HTTPS", "Website response and headers")
    r=http(h)
    if isinstance(r,str):
        print(R+r+W)
    else:
        print(G+"Final URL:"+W, r.url)
        print(G+"Status:"+W, r.status_code)
        print(Y+"Headers:"+W)
        for k,v in r.headers.items():
            print(f"{k}: {v}")

    section("SSL / TLS", "Encryption certificate details")
    print(ssl_info(h))

    section("PORT SCAN", "Which network ports are open")
    for p,s in ports(h).items():
        color=G if s=="OPEN" else R
        print(color+f"{p}: {s}"+W)

if __name__=="__main__":
    main()
