<!--
SPDX-FileCopyrightText: 2026 The P4 Language Consortium

SPDX-License-Identifier: Apache-2.0
-->

# spdlog

This is a copy of the headers of [spdlog](https://github.com/gabime/spdlog)
v1.17.0 (`include/spdlog`), with the [fmt](https://github.com/fmtlib/fmt) 12.1.0
that comes with it. BMv2 installs them in `bm/spdlog`, so that they do not
conflict with an installed spdlog. The only change is the prefix of the include
paths: `spdlog/` became `bm/spdlog/`. The license notices, `LICENSE` and
`bm/spdlog/fmt/bundled/fmt.license.rst`, are installed with the headers.

To update, replace `bm/spdlog` with `include/spdlog` of the new release, and run
this command here:

    find bm/spdlog -name '*.h' -exec sed -i -E 's|^([[:space:]]*#[[:space:]]*include[[:space:]]*[<"])spdlog/|\1bm/spdlog/|' {} +

Then update the list of headers in `Makefile.am`, and this file.
