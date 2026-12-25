import socket,sys
socket.setdefaulttimeout(5)
bad=[]
for l in open(sys.argv[1]).read().split('\n'):
    if not l:continue
    n=l[2:];ok=False
    for h in ([n] if l[0]=='e' else [n,'www.'+n,'sync.'+n,'cdn.'+n,'track.'+n]):
        try:socket.getaddrinfo(h,443);ok=True;break
        except OSError:pass
    if not ok:bad.append(l)
print('NOMS_ABSENTS',bad)
