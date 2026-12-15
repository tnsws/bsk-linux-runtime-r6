#!/usr/bin/env python3
"""Native Debian 12 runtime collector for BelSekolahKu (developer only)."""
import argparse, json, os, platform, re, shutil, subprocess, tempfile, sys, tarfile
from pathlib import Path
import build
REQ={'sqlite3','session','openssl','fileinfo','sodium','mbstring','gd','ctype','iconv','filter','pcre','json','hash','date'}
CORE={'libc.so.6','libm.so.6','libpthread.so.0','libdl.so.2','librt.so.1','libresolv.so.2','libutil.so.1','libanl.so.1','libnss_files.so.2','libnss_dns.so.2','libmvec.so.1','libthread_db.so.1'}
def host_core(n): return n in CORE or n.startswith('ld-linux')
def run(args,env=None,timeout=60):
    return subprocess.run([str(x) for x in args],check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,env=env,timeout=timeout).stdout

def env_clean():
    e=dict(os.environ)
    for k in ('LD_PRELOAD','LD_LIBRARY_PATH','LD_AUDIT','PHPRC','PHP_INI_SCAN_DIR','PHP_EXTENSION_DIR'): e.pop(k,None)
    e.update(LC_ALL='C',PHP_INI_SCAN_DIR='')
    return e

def parse_ldd(s):
    result={}
    for line in s.splitlines():
        if 'not found' in line: raise ValueError('Dependensi hilang: '+line.strip())
        m=re.match(r'^\s*(\S+)\s+=>\s+(/\S+)\s+\(',line)
        if m:
            n,p=m.groups()
            if not re.fullmatch(r'[A-Za-z0-9_.+\-]+',n): raise ValueError('SONAME tidak aman: '+n)
            if n in result and result[n]!=p: raise ValueError('SONAME konflik: '+n)
            result[n]=p
    return result

def owner(path):
    variants=[str(path),str(Path(path).resolve())]
    for p in list(variants):
        if p.startswith('/usr/lib/'): variants.append(p[4:])
        if p.startswith('/lib/'): variants.append('/usr'+p)
    for p in dict.fromkeys(variants):
        try: lines=run(['dpkg-query','-S',p],env_clean()).splitlines()
        except subprocess.CalledProcessError: continue
        names={line.split(': ',1)[0] for line in lines if ': ' in line and line.split(': ',1)[1]==p}
        if len(names)==1:
            name=names.pop()
            if re.fullmatch(r'[a-z0-9][a-z0-9+.-]*(?::[a-z0-9]+)?',name):return name
    raise ValueError('File tidak terlacak ke paket Debian: '+str(path))

def package_record(name):
    fields=run(['dpkg-query','-W','-f=${Package}\t${Version}\t${Architecture}\t${source:Package}\t${source:Version}\n',name],env_clean()).strip().split('\t')
    if len(fields)!=5 or not all(fields): raise ValueError('Metadata paket tidak lengkap: '+name)
    return fields

def phpopts(ext,modules):
    return ['-n','-d','extension_dir='+str(ext)]+[v for m in modules for v in ('-d','extension='+m)]

def json_php(php,opts,script,e):
    p=subprocess.run([str(php),*opts,'-r',script],check=True,capture_output=True,text=True,env=e,timeout=60)
    if p.stderr.strip(): raise ValueError('PHP startup/probe warning: '+p.stderr[:500])
    return json.loads(p.stdout)

def smoke(root,modules,arch):
    e=env_clean();e['LD_LIBRARY_PATH']=str(root/'lib')
    php=root/'bin/php'; ff=root/'bin/ffplay';opts=phpopts(root/'ext',modules)
    for f in [php,ff,*sorted((root/'ext').glob('*.so'))]:
        if build.executable_arch(f,False)!=arch:raise ValueError('Arsitektur salah: '+str(f))
        for name,path in parse_ldd(run(['ldd',f],e)).items():
            if not host_core(name) and not Path(path).resolve().is_relative_to((root/'lib').resolve()): raise ValueError('Fallback library sistem: '+name+' -> '+path)
    info=json_php(php,opts,'''$d=new SQLite3(':memory:');$d->enableExceptions(true);$d->exec('CREATE TABLE t (x); INSERT INTO t VALUES(9)');$b=new SQLite3(':memory:');$s=$d->backup($b)&&$b->querySingle('SELECT x FROM t')===9;$k=sodium_crypto_sign_keypair();$sig=sodium_crypto_sign_detached('bsk',sodium_crypto_sign_secretkey($k));$g=imagecreatetruecolor(2,2);echo json_encode([PHP_VERSION,get_loaded_extensions(),$s,sodium_crypto_sign_verify_detached($sig,'bsk',sodium_crypto_sign_publickey($k)),imagesx($g)===2,mb_strlen('é','UTF-8')===1]);''',e)
    if not REQ <= {x.lower() for x in info[1]} or not all(info[2:]):raise ValueError('Probe PHP/SQLite/Sodium/GD gagal')
    version=run([ff,'-version'],e).splitlines()[0]
    if not version.startswith('ffplay version'):raise ValueError('FFplay tidak dapat dijalankan')
    return info[0],version

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--out',type=Path,default=Path.cwd());a=p.parse_args()
    osrel=platform.freedesktop_os_release() if platform.system()=='Linux' else {}
    arch={'x86_64':'amd64','aarch64':'arm64'}.get(platform.machine());target='linux-'+str(arch)
    if osrel.get('ID')!='debian' or osrel.get('VERSION_ID')!='12' or not arch:raise ValueError('Gunakan Debian 12 (bookworm) native amd64 atau arm64. Jangan ubah repositori Chromebook yang berbeda versi.')
    if os.geteuid()==0:raise ValueError('Jalankan kolektor sebagai pengguna biasa, bukan sudo.')
    if run(['dpkg','--print-architecture'],env_clean()).strip()!=arch:raise ValueError('Arsitektur dpkg dan kernel berbeda')
    out=a.out.resolve();out.mkdir(parents=True,exist_ok=True);dest=out/f'bsk-runtime-{target}-r6.tar.gz'
    if dest.exists():raise ValueError('Arsip sudah ada; tidak ditimpa: '+str(dest))
    php=Path('/usr/bin/php8.2');ff=Path('/usr/bin/ffplay')
    if not php.is_file() or not ff.is_file():raise ValueError('Pasang paket developer yang tercantum dalam README terlebih dahulu.')
    e=env_clean();version,ext,builtin=json_php(php,['-n'],'echo json_encode([PHP_VERSION,PHP_EXTENSION_DIR,get_loaded_extensions()]);',e)
    if not version.startswith('8.2.'):raise ValueError('PHP bukan seri 8.2')
    ext=Path(ext);builtin={x.lower() for x in builtin};modules=sorted(REQ-builtin)
    inputs=[php,ff]+[ext/(x+'.so') for x in modules]
    for f in inputs:
        if not f.is_file():raise ValueError('Modul/binary hilang: '+str(f))
    with tempfile.TemporaryDirectory(prefix='.bsk-collect-',dir=out) as tmp:
        top=Path(tmp);root=top/'runtime-input'/target
        for d in ('bin','ext','lib','licenses/notices'): (root/d).mkdir(parents=True)
        origins={}
        def copy(f,rel):
            d=root/rel
            if d.exists() and build.digest(d)!=build.digest(f):raise ValueError('Konflik library: '+rel)
            if not d.exists():shutil.copy2(f,d)
            origins[rel]=owner(f)
        copy(php,'bin/php');copy(ff,'bin/ffplay')
        for f in inputs[2:]:copy(f,'ext/'+f.name)
        for f in inputs:
            for n,src in parse_ldd(run(['ldd',f],e)).items():
                if not host_core(n):copy(Path(src),'lib/'+n)
        for f in (root/'lib').iterdir():
            if build.executable_arch(f,False)!=arch:raise ValueError('Library salah arsitektur: '+f.name)
        records={n:package_record(n) for n in sorted(set(origins.values()))}
        for n,rec in records.items():
            copyright=Path('/usr/share/doc')/rec[0]/'copyright'
            if not copyright.is_file():raise ValueError('Copyright paket tidak tersedia: '+n)
            shutil.copyfile(copyright,root/'licenses/notices'/(n.replace(':','_')+'.txt'))
        (root/'licenses/package-files.json').write_text(json.dumps(origins,indent=2,sort_keys=True)+'\n')
        (root/'licenses/debian-packages.tsv').write_text('Package\tVersion\tArchitecture\tSource\tSourceVersion\n'+'\n'.join('\t'.join(rec) for rec in records.values())+'\n')
        srcs=sorted({(v[3],v[4]) for v in records.values()})
        (root/'licenses/SOURCES.txt').write_text('KANDIDAT INTERNAL, BELUM DISETUJUI UNTUK REDISTRIBUSI.\nAsal: paket terpasang Debian 12; periksa repository resmi dan metadata apt.\nSumber persis perlu diarsipkan sesuai lisensi sebelum distribusi.\nhttps://packages.debian.org/ ; https://snapshot.debian.org/\nGunakan apt-get source nama=versi dengan deb-src yang sesuai.\n\n'+'\n'.join(f'{n}={v}' for n,v in srcs)+'\n')
        v,player=smoke(root,modules,arch)
        if v!=version:raise ValueError('Versi probe berbeda')
        build.create_manifest(root,target,version,modules,sorted(REQ&builtin),'Debian 12 native collector R6; internal QA candidate; source/license inventory under licenses/.')
        (top/'RUNTIME-QA.txt').write_text(f'Target: {target}\nPHP: {v}\nFFplay: {player}\nPASS: bundled PHP extensions, SQLite backup, Sodium, GD, mbstring, FFplay -version, ldd and hash manifest.\nNOT TESTED: clean host, physical audio, application install, ChromeOS, redistribution clearance.\n')
        packed=top/'archive.tar.gz'
        with tarfile.open(packed,'w:gz',compresslevel=3) as tar:
            tar.add(top/'runtime-input',arcname='runtime-input');tar.add(top/'RUNTIME-QA.txt',arcname='RUNTIME-QA.txt')
        # Validate the archive without touching destination, then publish.
        with tarfile.open(packed,'r:gz') as tar:
            names=tar.getnames()
            if f'runtime-input/{target}/runtime-manifest.json' not in names:raise ValueError('Manifest tidak terdapat pada arsip')
        if dest.exists():raise ValueError('Output muncul saat proses; tidak ditimpa')
        os.link(packed,dest)
    print('PASS: Kandidat runtime tersimpan:',dest)
    print('SHA256:',build.digest(dest));print('Belum merupakan installer final.')
if __name__=='__main__':
    try:main()
    except (ValueError,OSError,subprocess.SubprocessError,KeyError) as ex:print('GAGAL:',ex,file=sys.stderr);sys.exit(1)
