import importlib.util, sys, tempfile, unittest, pathlib, subprocess, os
P=pathlib.Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('collector',P/'collect-linux-r6.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class Test(unittest.TestCase):
 def test_ldd(self):
  self.assertEqual(m.parse_ldd(' linux-vdso.so.1 (0x1)\n libfoo.so.1 => /lib/libfoo.so.1 (0x2)\n /lib64/ld-linux-x86-64.so.2 (0x3)\n'),{'libfoo.so.1':'/lib/libfoo.so.1'})
 def test_missing(self):
  with self.assertRaises(ValueError):m.parse_ldd(' libfoo.so.1 => not found')
 def test_bad_soname(self):
  with self.assertRaises(ValueError):m.parse_ldd(' ../bad.so => /lib/bad.so (0x2)')
 def test_conflict(self):
  with self.assertRaises(ValueError):m.parse_ldd(' foo.so => /lib/a (0x1)\n foo.so => /lib/b (0x2)')
 def test_core(self):self.assertTrue(m.host_core('libc.so.6'));self.assertTrue(m.host_core('ld-linux-aarch64.so.1'));self.assertFalse(m.host_core('libsqlite3.so.0'))
 def test_options(self):self.assertEqual(m.phpopts('/x/ext',['gd','sqlite3']),['-n','-d','extension_dir=/x/ext','-d','extension=gd','-d','extension=sqlite3'])
 def test_env(self):
  from unittest.mock import patch
  with patch.dict(os.environ,{'LD_PRELOAD':'bogus','PHPRC':'wrong','PHP_INI_SCAN_DIR':'bad'}):
   e=m.env_clean();self.assertNotIn('LD_PRELOAD',e);self.assertNotIn('PHPRC',e);self.assertEqual(e['PHP_INI_SCAN_DIR'],'')
 def test_real_package(self):
  if not pathlib.Path('/usr/bin/ffplay').exists():self.skipTest('no ffplay on host')
  n=m.owner(pathlib.Path('/usr/bin/ffplay'));self.assertEqual(n.split(':')[0],'ffmpeg');self.assertEqual(m.package_record(n)[0],'ffmpeg')
 def test_real_ldd(self):
  if not pathlib.Path('/usr/bin/ffplay').exists():self.skipTest('no ffplay on host')
  libs=m.parse_ldd(m.run(['ldd','/usr/bin/ffplay'],m.env_clean()));self.assertIn('libc.so.6',libs);self.assertTrue(len(libs)>5)
 def test_host_guard(self):
  if m.platform.freedesktop_os_release().get('VERSION_ID')=='12':self.skipTest('requires non-12 host')
  with tempfile.TemporaryDirectory() as t:
   p=subprocess.run([sys.executable,str(P/'collect-linux-r6.py'),'--out',t],capture_output=True,text=True);self.assertNotEqual(p.returncode,0);self.assertIn('Debian 12',p.stderr);self.assertEqual(list(pathlib.Path(t).iterdir()),[])
if __name__=='__main__':unittest.main(verbosity=2)
