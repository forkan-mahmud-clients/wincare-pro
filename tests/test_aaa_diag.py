"""Temporary CI diagnostic: surface Windows failure via annotation."""
import os, subprocess, sys, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
class DiagTests(unittest.TestCase):
    def test_diag(self):
        if os.environ.get("WINCARE_DIAG") == "1":
            self.skipTest("inner")
        env = dict(os.environ, WINCARE_DIAG="1")
        mods = sorted(f"tests.{p.stem}" for p in (ROOT/"tests").glob("test_*.py") if p.stem != "test_aaa_diag")
        r = subprocess.run([sys.executable,"-m","unittest",*mods],cwd=ROOT,env=env,capture_output=True,text=True,timeout=900)
        if r.returncode != 0:
            out=r.stdout+r.stderr
            i=out.find("=====")
            tail=out[i:i+3500] if i>=0 else out[-3500:]
            print("::error title=DIAG::"+tail.replace("%","%25").replace("\r","").replace("\n","%0A"),flush=True)
        self.assertEqual(r.returncode,0,"see DIAG annotation")
