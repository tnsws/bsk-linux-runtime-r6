#!/usr/bin/env python3
"""Offline packaging tool for trusted developer input. Python is needed on build host only."""
import argparse, hashlib, json, os, re, shutil, sqlite3, stat, struct, subprocess, sys, tempfile
from pathlib import Path
HERE=Path(__file__).resolve().parent
TARGETS=json.loads((HERE/'targets.json').read_text())

def fail(msg): raise ValueError(msg)
def digest(p):
    h=hashlib.sha256()
    with p.open('rb') as f:
        for c in iter(lambda:f.read(1024*1024),b''): h.update(c)
    return h.hexdigest()
def inventory(root,exclude=()):
    if not root.is_dir() or root.is_symlink(): fail(f'Folder tidak aman: {root}')
    out={}; seen=set()
    for p in root.rglob('*'):
        rel=p.relative_to(root).as_posix()
        if p.is_symlink() or not (p.is_dir() or p.is_file()): fail('Symlink/special file ditolak: '+rel)
        if any(not x or x in ('.','..') or x[-1] in '. ' or any(c in x for c in '\\:*?"<>|\r\n') or re.match(r'(?i)^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\.|$)',x) for x in rel.split('/')): fail('Path tidak portabel: '+rel)
        if rel.casefold() in seen: fail('Bentrok nama file: '+rel)
        seen.add(rel.casefold())
        if p.is_file() and rel not in exclude: out[rel]=digest(p)
    return dict(sorted(out.items()))
def executable_arch(path,win):
    with path.open('rb') as f:
        h=f.read(64)
        if win:
            if h[:2]!=b'MZ' or len(h)<64: fail('Bukan PE: '+str(path))
            off=struct.unpack_from('<I',h,60)[0];f.seek(off);p=f.read(26)
            if p[:4]!=b'PE\0\0' or len(p)<26: fail('PE rusak: '+str(path))
            machine=struct.unpack_from('<H',p,4)[0];magic=struct.unpack_from('<H',p,24)[0]
            return {(0x14c,0x10b):'x86',(0x8664,0x20b):'x64'}.get((machine,magic))
        if h[:4]!=b'\x7fELF' or len(h)<64 or h[4:6]!=b'\x02\x01': fail('Bukan ELF 64-bit little endian: '+str(path))
        return {62:'amd64',183:'arm64'}.get(struct.unpack_from('<H',h,18)[0])
def validate_runtime(root,target):
    if target not in TARGETS: fail('Target tidak dikenal')
    manifest=root/'runtime-manifest.json'
    if not manifest.is_file(): fail('Runtime belum tersedia: '+str(manifest))
    m=json.loads(manifest.read_text(encoding='utf-8'))
    if not isinstance(m,dict) or m.get('target')!=target or m.get('format')!=1: fail('Manifest target salah')
    if m.get('files')!=inventory(root,('runtime-manifest.json',)): fail('Hash/isi runtime tidak cocok')
    if not isinstance(m.get('provenance'),str) or len(m['provenance'].strip())<20: fail('Provenance runtime wajib dicatat')
    if not isinstance(m.get('php_version'),str) or not re.fullmatch(r'8\.[234]\.\d+(?:-\d+)?',m['php_version']): fail('Versi PHP tidak valid')
    win=target.startswith('win-'); arch=TARGETS[target]['arch']; minor=m['php_version'].split('.')[1]
    if win and minor!=('2' if 'legacy' in target else '4'): fail('Versi PHP tidak sesuai target Windows')
    modules=m.get('extensions');builtins=m.get('builtins')
    if not isinstance(builtins,list) or any(not isinstance(x,str) or not re.fullmatch(r'[a-z][a-z0-9_]*',x) for x in builtins): fail('Daftar ekstensi built-in tidak valid')
    if not isinstance(modules,list) or any(not isinstance(x,str) or not re.fullmatch(r'[a-z][a-z0-9_]*',x) for x in modules) or len(set(modules))!=len(modules): fail('Daftar ekstensi dinamis tidak valid')
    if set(modules)&set(builtins) or not {'sqlite3','session','openssl','fileinfo','sodium','mbstring','gd','ctype','iconv','filter','pcre','json','hash','date'} <= (set(modules)|set(builtins)): fail('Manifest tidak mendeklarasikan seluruh ekstensi wajib')
    audio='audio-x86/ffplay.exe' if target=='win-legacy-x64' else 'ffplay.exe'
    required=['php.exe',audio,'vcruntime140.dll'] if win else ['bin/php','bin/ffplay']
    for f in required:
        if not (root/f).is_file() or executable_arch(root/f,win)!=('x86' if target=='win-legacy-x64' and f==audio else arch): fail('Binary hilang/salah arsitektur: '+f)
    if win and 'legacy' in target:
        for f in ['ucrtbase.dll','api-ms-win-crt-runtime-l1-1-0.dll']:
            if not (root/f).is_file() or executable_arch(root/f,True)!=arch: fail('Kandidat UCRT app-local belum lengkap: '+f)
    for e in modules:
        name='ext/'+('php_'+e+'.dll' if win else e+'.so')
        if not (root/name).is_file() or executable_arch(root/name,win)!=arch: fail('Ekstensi hilang/salah arsitektur: '+name)
    for name in m['files']:
        p=root/name
        if win and p.suffix.lower() in ('.exe','.dll') and executable_arch(p,True)!=('x86' if target=='win-legacy-x64' and name.startswith('audio-x86/') else arch): fail('DLL/EXE lintas arsitektur: '+name)
    if not any(f.startswith('licenses/') for f in m['files']): fail('Notices/lisensi redistribusi wajib disertakan')
    if 'licenses/SOURCES.txt' not in m['files']: fail('SOURCES.txt wajib memuat sumber tepat build dan ketentuan redistribusi')
    if 'php.ini' in m['files']: fail('php.ini dibuat builder, jangan sertakan konfigurasi tak terkendali')
    return m

def create_manifest(root,target,version,modules,builtins,provenance):
    m={'format':1,'target':target,'php_version':version,'extensions':modules,'builtins':builtins,'provenance':provenance,'files':inventory(root,('runtime-manifest.json',))}
    p=root/'runtime-manifest.json';p.write_text(json.dumps(m,indent=2)+'\n',encoding='utf-8');return validate_runtime(root,target)

def check_source(root):
    if not (root/'README-STAGE08.md').is_file() or not (root/'runtime/check.php').is_file(): fail('Pilih source kandidat Tahap 9')
    if json.loads((root/'release.json').read_text())!={'release':8,'schema':2}: fail('Baseline source bukan Tahap 8')
    key=(root/'engine/license-public.key').read_text().strip()
    if not re.fullmatch(r'[a-f0-9]{64}',key) or key=='0'*64: fail('Pasang public key developer sebelum build; private key tidak boleh ikut')
    for d in ['storage/license','storage/launcher','storage/engine']:
        files={p.name for p in (root/d).iterdir()}
        if not files.issubset({'README.txt','.htaccess'}): fail('Source bukan instalasi bersih: '+d)
    if (root/'storage/maintenance-pending').exists() or set(x.name for x in (root/'storage').iterdir())-{'license','launcher','engine','database','sekolah','.htaccess','maintenance'}: fail('Data transaksi/operasional tidak boleh masuk paket')
    md=root/'storage/maintenance'
    if md.exists() and any(md.iterdir()): fail('Jurnal maintenance tidak boleh dibundel')
    db=root/'storage/database/belsekolahku.sqlite'
    if set(x.name for x in db.parent.iterdir())!={db.name}: fail('Database memiliki file tambahan/WAL')
    with sqlite3.connect(db.resolve().as_uri()+'?mode=ro&immutable=1',uri=True) as d:
        if d.execute('pragma integrity_check').fetchone()[0]!='ok' or d.execute('pragma user_version').fetchone()[0]!=2: fail('SQLite seed invalid')
        if d.execute('select count(*) from xcapps_auth_users').fetchone()[0]!=1: fail('Seed akun bukan instalasi bersih')
        for table in ('xcapps_bell_events','xcapps_auth_login_sessions','xcapps_auth_logs','xcapps_bel','xcapps_jadwal','xcapps_jadwal_ujian','xcapps_logs'):
            if d.execute('select count(*) from '+table).fetchone()[0]!=0: fail('Seed berisi data operasional: '+table)
    return key

def stage(source,bundle,target,dest):
    m=validate_runtime(bundle,target);check_source(source)
    if dest.exists(): fail('Folder staging sudah ada')
    # Windows R5 uses the same conservative file filter as build-local.php.
    profile=json.loads((source/'packaging/windows-release-profile.json').read_text()) if target.startswith('win-') else None
    if profile and profile.get('profile')!='windows-r5': fail('Profil distribusi salah')
    def ignore(folder,names):
        p=Path(folder)
        omit=[]
        for n in names:
            q=p/n; rel=q.relative_to(source).as_posix(); rel_dir=rel+'/' if q.is_dir() else rel
            if p==source and n in ('tests','packaging','.git'): omit.append(n);continue
            if p==source/'runtime' and (n in TARGETS or n=='installed-target.txt'): omit.append(n);continue
            if profile and (rel in profile['exclude_files'] or any(rel_dir.startswith(x) for x in profile['exclude_prefixes']) or (rel.startswith('assets/') and any(rel.lower().endswith(x) for x in profile['exclude_asset_suffixes']))): omit.append(n)
        return omit
    files=inventory(source)
    if any((p.lower().endswith(('.key','.pfx','.p12','.pem')) and p!='engine/license-public.key') or Path(p).name in ('developer-license.php','developer-update.php') for p in files): fail('File kunci atau tool developer ditemukan dalam source sekolah')
    shutil.copytree(source,dest,ignore=ignore)
    r=dest/'runtime'/target;shutil.copytree(bundle,r)
    if inventory(r,('runtime-manifest.json',))!=m['files']: fail('Runtime berubah saat disalin')
    (dest/'runtime/installed-target.txt').write_bytes((target+('\r\n' if target.startswith('win-') else '\n')).encode())
    (dest/'release.json').write_text('{"release":9,"schema":2}\n')
    ini='[PHP]\nextension_dir="${BELSEKOLAHKU_EXT_DIR}"\n'+''.join('extension='+e+'\n' for e in m['extensions'])+'''date.timezone=Asia/Jakarta
expose_php=Off
display_errors=Off
log_errors=On
allow_url_fopen=Off
session.cookie_httponly=1
upload_max_filesize=50M
post_max_size=55M
memory_limit=256M
'''
    (r/'php.ini').write_text(ini)
    (r/'ini-empty').mkdir()
    if target.startswith('linux-'):
        for f in ['bin/php','bin/ffplay']:(r/f).chmod(0o755)
        for p in dest.glob('*.sh'):p.chmod(0o755)
    return m

def build_deb(payload,target,out):
    with tempfile.TemporaryDirectory(prefix='bsk-deb-') as tmp:
        root=Path(tmp);root.chmod(0o755);seed=root/'opt/belsekolahku-template';seed.parent.mkdir();shutil.move(str(payload),seed)
        seed.chmod(0o755)
        for p in seed.rglob('*'):
            p.chmod(0o755 if p.is_dir() or (p.stat().st_mode & 0o111) else 0o644)
        (root/'DEBIAN').mkdir();(root/'usr/bin').mkdir(parents=True);(root/'usr/share/applications').mkdir(parents=True)
        shutil.copy2(HERE/'linux-launch.sh',root/'usr/bin/belsekolahku');(root/'usr/bin/belsekolahku').chmod(0o755)
        icon_dir=root/'usr/share/icons/hicolor/512x512/apps';icon_dir.mkdir(parents=True)
        shutil.copy2(seed/'images/logo-512.png',icon_dir/'belsekolahku.png')
        (root/'usr/share/applications/belsekolahku.desktop').write_text('[Desktop Entry]\nType=Application\nName=BelSekolahKu\nIcon=belsekolahku\nExec=/usr/bin/belsekolahku\nTerminal=false\nCategories=Education;\n')
        for f in ['postinst','postrm']:
            shutil.copy2(HERE/('linux-'+f+'.sh'),root/'DEBIAN'/f);(root/'DEBIAN'/f).chmod(0o755)
        (root/'DEBIAN/control').write_text(f'Package: belsekolahku\nVersion: 9\nArchitecture: {TARGETS[target]["arch"]}\nMaintainer: BelSekolahKu Developer\nSection: education\nPriority: optional\nDepends: libc6 (>= 2.36), coreutils, xdg-utils\nDescription: Offline school bell; user-local data and runtime.\n')
        subprocess.run(['dpkg-deb','--root-owner-group','--build',str(root),str(out)],check=True)

def build_exe(payload,target,out,iscc):
    # Inno Setup compiler is a developer-host dependency only.
    if not iscc: fail('Compiler Inno Setup belum tersedia; gunakan --iscc /path/ISCC.exe')
    with tempfile.TemporaryDirectory(prefix='bsk-iss-') as tmp:
        t=Path(tmp);shutil.copy2(HERE/'installer.iss',t/'installer.iss')
        vals={'Target':target,'OutputName':TARGETS[target]['output'],'MinOS':TARGETS[target]['min'],'Payload':str(payload.resolve()),'OutputDir':str(out.parent.resolve())}
        if any(any(x in v for x in ['"','\r','\n']) for v in vals.values()):fail('Path build tidak valid')
        (t/'build-defines.iss').write_text(''.join(f'#define {k} "{v}"\n' for k,v in vals.items())+f'#define Is64 {int(target.endswith("x64"))}\n#define Legacy {int("legacy" in target)}\n')
        subprocess.run([iscc,str(t/'installer.iss')],check=True)
        if not out.is_file():fail('Compiler tidak menghasilkan EXE')

def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='cmd',required=True)
    for cmd in ('manifest','validate','build'):
        q=sub.add_parser(cmd);q.add_argument('target',choices=TARGETS);q.add_argument('runtime',type=Path)
        if cmd=='manifest':q.add_argument('--php-version',required=True);q.add_argument('--extensions',default='');q.add_argument('--builtins',default='');q.add_argument('--provenance',required=True)
        if cmd=='build':q.add_argument('--source',type=Path,default=HERE.parent);q.add_argument('--out',type=Path,required=True);q.add_argument('--iscc',default=shutil.which('ISCC.exe'));q.add_argument('--stage-only',action='store_true')
    a=p.parse_args();runtime=a.runtime.resolve();target=a.target
    if a.cmd=='manifest':create_manifest(runtime,target,a.php_version,a.extensions.split(',') if a.extensions else [],a.builtins.split(',') if a.builtins else [],a.provenance)
    elif a.cmd=='validate':validate_runtime(runtime,target)
    else:
        source=a.source.resolve();outdir=a.out.resolve()
        if outdir.is_relative_to(source) or runtime.is_relative_to(source):fail('Letakkan runtime input dan output di luar source')
        outdir.mkdir(parents=True,exist_ok=True)
        # Structural validation is NOT runtime/platform QA. Output is a candidate until tested.
        if a.stage_only:
            dest=outdir/(target+'-payload')
            if dest.exists():fail('Folder staging sudah ada')
            with tempfile.TemporaryDirectory(prefix='.bsk-stage-',dir=outdir) as tmp:
                payload=Path(tmp)/'payload';stage(source,runtime,target,payload);payload.rename(dest)
        else:
            out=outdir/(TARGETS[target]['output']+('.exe' if target.startswith('win-') else '.deb'))
            if out.exists():fail('Output sudah ada; tidak ditimpa')
            if target.startswith('win-') and not a.iscc:fail('Inno Setup compiler belum tersedia')
            with tempfile.TemporaryDirectory(prefix='bsk-build-') as tmp:
                payload=Path(tmp)/'payload';stage(source,runtime,target,payload)
                if target.startswith('win-'):build_exe(payload,target,out,a.iscc)
                else:build_deb(payload,target,out)
            out.with_suffix(out.suffix+'.sha256').write_text(digest(out)+'  '+out.name+'\n');print(out)
    print('OK: pemeriksaan struktur/hash, bukan sertifikasi kompatibilitas runtime.')
if __name__=='__main__':
    try:main()
    except (ValueError,OSError,KeyError,TypeError,subprocess.CalledProcessError,sqlite3.Error) as e:print('GAGAL:',e,file=sys.stderr);sys.exit(1)
