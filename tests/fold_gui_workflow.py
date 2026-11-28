import argparse
import subprocess
import tempfile
from pathlib import Path
p=argparse.ArgumentParser()
p.add_argument("--native",type=Path,required=True)
p.add_argument("--driver",type=Path,required=True)
args=p.parse_args()
with tempfile.TemporaryDirectory(prefix="fold-gui-") as directory:
    root=Path(directory)/"fixture"
    subprocess.run([str(args.native),str(root)],check=True,capture_output=True)
    subprocess.run([str(args.driver),str(root/"saved"),str(root/"original.exe")],check=True)
