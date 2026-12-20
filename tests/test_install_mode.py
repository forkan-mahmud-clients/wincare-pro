"""0.2.8 Install Mode: detector, 800/q50 5fps, priority input,
paused polling endpoints, simulated saturation."""
import os, sys, tempfile, threading, time, unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]; sys.path.insert(0,str(ROOT/"src"))
class InstallModeTests(unittest.TestCase):
 def setUp(self):
  self._tmp=tempfile.TemporaryDirectory(); self._old=os.environ.get("WINCARE_DATA_DIR")
  os.environ["WINCARE_DATA_DIR"]=str(Path(self._tmp.name)/"data")
  from pccleaner import remote_server as rs; self.rs=rs
 def tearDown(self):
  os.environ.pop("WINCARE_DATA_DIR",None) if self._old is None else os.environ.__setitem__("WINCARE_DATA_DIR",self._old)
  self._tmp.cleanup()
 def test_detector(self):
  f=self.rs.installer_from_processes
  self.assertTrue(f([("msiexec.exe","C:\\Windows\\System32\\msiexec.exe")])[0])
  self.assertTrue(f([("The Hunter Pro Setup.exe","C:\\Users\\x\\Downloads\\setup.exe")])[0])
  self.assertTrue(f([("consent.exe","")])[0])
  self.assertFalse(f([("chrome.exe","C:\\Program Files\\Chrome\\chrome.exe"),("updater.exe","C:\\Program Files\\App\\updater.exe")])[0])
 def test_install_profile_and_period(self):
  b=self.rs.FrameBroker(capture_fn=lambda *a,**k:None)
  b._install_mode=True; b._installer_name="msiexec.exe"
  self.assertEqual(b._effective_profile(),(800,50))
  self.assertEqual(self.rs.STREAM_INSTALL_PERIOD,0.20)
  self.assertTrue(b.health()["install_mode"]); self.assertEqual(b.install_info()["installer"],"msiexec.exe")
 def test_priority_click_jumps_move_flood(self):
  order=[]; gate=threading.Event()
  class Inj: pass
  w=self.rs.InputWorker(Inj())
  fut=[]
  def submit_async(name,prio,fn=None):
   fut.append(threading.Thread(target=lambda:w.submit(fn or (lambda:order.append(name)),timeout=5,priority=prio),daemon=True)); fut[-1].start()
  submit_async("block",2,fn=lambda:(gate.wait(2),order.append("block"))); time.sleep(.2)
  # replace first with gated via direct queue test instead: use worker queue ordering
  for i in range(5): submit_async(f"move{i}",2)
  time.sleep(.1); submit_async("click",0)
  gate.set()
  for th in fut: th.join(5)
  self.assertIn("click",order)
  self.assertLess(order.index("click"),order.index("move4"))
 def test_saturation_frames_flow_install(self):
  n={"n":0}
  def cap(w,q,thumb,force,cheap=False):
   time.sleep(.15); n["n"]+=1
   assert cheap is True and w==800 and q==50
   return b"\xff\xd8f%d"%n["n"],w,450,bytes([n["n"]%250])*10
  old=self.rs.detect_installer; self.rs.detect_installer=lambda:(True,"msiexec.exe")
  b=self.rs.FrameBroker(capture_fn=cap); b._install_mode=True; b.start()
  try:
   seqs=[]; end=time.monotonic()+3
   while time.monotonic()<end and len(seqs)<3:
    fr=b.request(since=seqs[-1] if seqs else 0,wait_s=.6)
    if fr and fr["changed"]: seqs.append(fr["seq"]); self.assertTrue(fr["install_mode"])
   self.assertGreaterEqual(len(seqs),3)
  finally: b.stop(); self.rs.detect_installer=old
 def test_version_and_phone_pause(self):
  from pccleaner import __version__; self.assertEqual(__version__,"0.3.0")
  kt=(ROOT/"android/app/src/main/java/com/dgrowth/wincarepro/MainActivity.kt").read_text(encoding="utf-8")
  self.assertIn("X-Install-Mode",kt); self.assertIn("Install চলছে",kt)
  self.assertIn("!installMode && started",kt)
  build=(ROOT/"android/build.sh").read_text(encoding="utf-8")
  self.assertIn('VERSION_NAME="0.3.0"',build); self.assertIn("VERSION_CODE=22",build)
if __name__=="__main__": unittest.main()
