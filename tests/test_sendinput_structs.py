import ctypes, os, sys, tempfile, unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]; sys.path.insert(0,str(ROOT/"src"))
class SendInputTests(unittest.TestCase):
 def test_struct_sizes(self):
  from pccleaner.remote_server import _input_structs
  mi,ki,hi,inp=_input_structs()
  ptr=ctypes.sizeof(ctypes.c_size_t)
  if ptr==8:
   self.assertEqual(ctypes.sizeof(mi),32)
   self.assertEqual(ctypes.sizeof(ki),24)
   self.assertEqual(ctypes.sizeof(hi),8)
   self.assertEqual(ctypes.sizeof(inp),40)
  else:
   self.assertEqual(ctypes.sizeof(inp),28)
 def test_offsets(self):
  from pccleaner.remote_server import _input_structs
  mi,ki,hi,inp=_input_structs()
  self.assertEqual(inp.type.offset,0)
  self.assertEqual(inp.u.offset,8 if ctypes.sizeof(ctypes.c_size_t)==8 else 4)
 def test_version(self):
  from pccleaner import __version__; self.assertEqual(__version__,"0.3.3")
  build=(ROOT/"android/build.sh").read_text(encoding="utf-8")
  self.assertIn('VERSION_NAME="0.3.3"',build); self.assertIn("VERSION_CODE=25",build)
 def test_fallback_and_error_logging_present(self):
  src=(ROOT/"src/pccleaner/remote_server.py").read_text(encoding="utf-8")
  for s in ["use_last_error=True","get_last_error","mouse_event","keybd_event","OpenInputDesktop","SetThreadDesktop","WTSGetActiveConsoleSessionId","input_fallback"]:
   self.assertIn(s,src)
if __name__=="__main__": unittest.main()
