#!/usr/bin/env python3

# SPDX-FileCopyrightText: 2026 Subham Shah
#
# SPDX-License-Identifier: Apache-2.0

"""Check that the installed CLIs run and load the BMv2 modules from PYTHON_DIR,
and not another copy, for example one that is installed in the system.

With --importable, the interpreter that runs this script must also find the
modules by itself, as in a virtual environment.
"""

import argparse
import importlib
import os
import re
import subprocess
import sys

# The BMv2 modules that each CLI must load to print its help.
CLIS = {
    "bm_CLI": {"bmpy_utils", "bm_runtime"},
    "bm_nanomsg_events": set(),
    "bm_p4dbg": {"runtime_CLI", "bmpy_utils", "bm_runtime"},
    "pna_nic_CLI": {"runtime_CLI", "bmpy_utils", "bm_runtime", "pnic_runtime"},
    "psa_switch_CLI": {"runtime_CLI", "bmpy_utils", "bm_runtime", "pswitch_runtime"},
    "simple_switch_CLI": {"runtime_CLI", "bmpy_utils", "bm_runtime", "sswitch_runtime"},
}


def check_cli(bin_dir, python_dir, cli, modules):
    # In verbose mode, Python prints the file of each module that it loads.
    env = dict(os.environ, PYTHONVERBOSE="1")
    env.pop("PYTHONPATH", None)
    result = subprocess.run([os.path.join(bin_dir, cli), "--help"], env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            universal_newlines=True)
    if result.returncode != 0 or "usage:" not in result.stdout:
        sys.exit("{} --help failed:\n{}".format(cli, result.stderr[-2000:]))
    files = re.findall(r"^# (?:code object from '?|.* matches )(/.*\.py)", result.stderr, re.M)
    for module in sorted(modules):
        loaded = {f for f in files if re.search(r"/{}(\.py|/__init__\.py)$".format(module), f)}
        expected = {os.path.join(python_dir, module + ".py"),
                    os.path.join(python_dir, module, "__init__.py")}
        if not loaded or not loaded <= expected:
            sys.exit("{} loads {} from {}, expected {}".format(
                cli, module, sorted(loaded) or "nowhere", python_dir))
    print("{}: OK".format(cli))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--importable", action="store_true")
    parser.add_argument("bin_dir")
    parser.add_argument("python_dir")
    args = parser.parse_args()

    for cli, modules in sorted(CLIS.items()):
        check_cli(args.bin_dir, args.python_dir, cli, modules)
    if args.importable:
        for module in sorted(set.union(*CLIS.values())):
            path = importlib.import_module(module).__file__
            if not path.startswith(os.path.join(args.python_dir, "")):
                sys.exit("import {} finds {}, expected {}".format(module, path, args.python_dir))
        print("import with {}: OK".format(sys.executable))


if __name__ == "__main__":
    main()
