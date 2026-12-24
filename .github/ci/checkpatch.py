"""Run Zephyr's checkpatch.pl with its original config on every commit of a PR range"""

import subprocess
import sys
from pathlib import Path

# go to zephyr-xenlib from this script location
REPO = Path(__file__).resolve().parents[2]
ZEPHYR = REPO.parent / "zephyr"
CHECKPATCH = ZEPHYR / "scripts" / "checkpatch.pl"

# pass original Zephyr RTOS config to script instead of local one
conf = []
for line in (ZEPHYR / ".checkpatch.conf").read_text().splitlines():
    # ignore comments
    text = line.split("#")[0]
    for word in text.split():
        conf.append(word)
# replace with abs path to original directory
conf = [w.replace("=scripts/", f"={ZEPHYR}/scripts/") for w in conf]

range_ = sys.argv[1]
sys.exit(subprocess.run(
    [str(CHECKPATCH), *conf, "--no-tree", "-g", range_],
    cwd=REPO).returncode)
