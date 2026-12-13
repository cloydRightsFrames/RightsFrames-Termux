import json,random,subprocess,sys,tempfile,unittest
from pathlib import Path
R=Path(__file__).resolve().parent.parent
class T(unittest.TestCase):
 def run_c(self,p):return subprocess.run([sys.executable,"-m","verifier.rf_verify",str(p)],cwd=R,capture_output=True)
 def test_bad(self):self.assertNotEqual(self.run_c(R/"test-vectors/tampered_split_view.json").returncode,0)
 def test_fuzz(self):
  g=random.Random(1337)
  with tempfile.TemporaryDirectory() as t:
   for i in range(50):
    p=Path(t)/f"{i}.json";p.write_text(json.dumps({f"k{j}":g.randbytes(8).hex() for j in range(3)}));self.assertNotEqual(self.run_c(p).returncode,0)
if __name__=="__main__":unittest.main()
