<!--
SPDX-FileCopyrightText: 2017 Barefoot Networks, Inc.

SPDX-License-Identifier: Apache-2.0
-->

You can fork the repo and submit a pull request in Github. For more information
send us an email (p4-dev@lists.p4.org).

### Issue types and labels

Choose **Bug** for unexpected behavior, **Feature** for new functionality,
or **Task** for maintenance work. For a question, use the `question` label
and leave the type unset.

Title tags are optional. For example, `[Bug] [PSA] Incorrect meter color`
sets the issue type to Bug and adds `bmv2-psa`. A pull request titled
`psa_switch: Fix meter colors` gets the same label. The workflow adds labels
when you open an issue or pull request or edit its title. It preserves
existing labels and issue types.

Use `core` for the simulator, `bmv2` for `simple_switch` and v1model,
`bmv2-psa` for `psa_switch`, and `bmv2-pna` for `pna_nic`. Build systems,
tests, and CI share `infrastructure`. GitHub groups merged pull requests
under the first matching [release category](.github/release.yml).

### Coding guidelines

Any contribution to the C++ core code (in particular the [bm_sim](src/bm_sim)
module) must respect the coding guidelines. We rely heavily on the [Google C++
Style Guide](https://google.github.io/styleguide/cppguide.html), with some
differences listed in this repository's
[wiki](https://github.com/p4lang/behavioral-model/wiki/Coding-guidelines).
Every submitted pull request will go through our CI tests, which include
running `cpplint.py` to ensure correct style and formatting.
You can run the following helper script to check code-style locally:

	./tools/check_style.sh

### Building locally

We recommend that you build with a recent C++ compiler and with `-Werror` since
our CI tests use this flag. In order to build with the same flags as the CI
tester, please run `configure` with the following flags:

    ./configure --with-pdfixed --with-pi --with-stress-tests --enable-debugger --enable-Werror

### Python CLI regression tests

For a CLI bug, check whether a static analysis rule enabled in CI reports
the error on the code before the fix. If the only failure is an undefined
name already caught by that rule, a dedicated test adds little coverage.

Keep tests that check what a command does. For example, a linter cannot
tell whether `mc_dump` prints the right ports for a link aggregation group.
To cover a command, add input and expected output to the
[CLI fixtures](targets/simple_switch/tests/CLI_tests/testdata). The
[test runner](targets/simple_switch/tests/CLI_tests/run_one_test.py.in)
compares each command's output with the text between consecutive `????`
lines in the corresponding `.out` file.
