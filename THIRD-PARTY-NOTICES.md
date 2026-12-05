# Third-party notices

The Rust code in this repository is under the licence in `LICENSE-MIT` and
`LICENSE-APACHE`. The material below is not.

## BusyBox 1.37.0

`fixtures/busybox/frozen/busybox` is a committed executable (206,712 bytes,
SHA-256 `7ba56acec9fb89deace4ebfab6f4baaa8d1b778754b8f7ae3dbd7cf7990fe380`).
Its strings identify it as `BusyBox v1.37.0 (2026-09-23 09:18:28 UTC)` and say
`Licensed under GPLv2`. The same timestamp is in the header of
`fixtures/busybox/frozen/.config` (`Busybox version: 1.37.0`).

The licence text shipped with upstream BusyBox 1.37.0 is
`fixtures/busybox/frozen/COPYING`. That file is `busybox-1.37.0/LICENSE` from
the upstream tarball. It states that version 2 of the GNU General Public
License is the only version under which this BusyBox may be distributed, and
it includes the GPL-2.0 text. BusyBox is not covered by the repository's
`MIT OR Apache-2.0` licence.

Corresponding source for this version:

https://busybox.net/downloads/busybox-1.37.0.tar.bz2

SHA-256 `3311dff32e746499f4df0d5df04d7eb396382d7e108bb9250e7b519b837043a4`,
which is the pin in `fixtures/busybox/frozen/Dockerfile` and
`fixtures/busybox/frozen/toolchain.txt`. That hash matches the file at the URL
above.

`fixtures/busybox/frozen/.config` is the configuration the committed build
copies out of the image (`Dockerfile` copies `/busybox.config` to
`/export/.config`, and `build.sh` copies that to `.config`). It is produced
from `make allnoconfig` plus `fixtures/busybox/frozen/apply-minimal-config.sh`.
`CONFIG_STATIC=y` is set and `CONFIG_PIE` is not.

The committed `Dockerfile` and `build.sh` download that tarball and do not
apply source patches. This repository contains no BusyBox patch file that
those scripts run. The binary was not rebuilt as part of adding this notice,
so an uncommitted local patch applied before the binary was committed cannot
be ruled out from these files alone. The binary's version banner and the
`.config` header carry the same timestamp.

`fixtures/busybox/frozen/readelf.txt` shows an `ET_EXEC` x86-64 binary with no
`PT_INTERP` program header. `fixtures/busybox/frozen/file.txt` says it is
statically linked and stripped.

The committed build recipe implies that a binary it produces contains musl.
`fixtures/busybox/frozen/Dockerfile` builds in `alpine:3.21` pinned by digest
`sha256:ce64758a109eb420d874a118f87920e625e12d3634e03b4a5573fd9f6e5d3507`.
Its first line calls the result "musl-static". It installs `build-base` and
links with `LDFLAGS="-static -no-pie"`. Alpine's C library is musl, so a
binary produced by that Dockerfile contains musl.

What was not verified: the committed `busybox` file was not rebuilt from that
Dockerfile, so these bytes are not shown to be that recipe's output. The
string `musl=1.2.5-r11 (Alpine 3.21 build-base)` written by the Dockerfile
`echo` into `toolchain.txt` is a literal, not a query of the Alpine package
database, so the exact musl package revision is not established.

`fixtures/busybox/frozen/COPYRIGHT.musl` is the `COPYRIGHT` file from the
upstream musl 1.2.5 release (`musl-1.2.5/COPYRIGHT` inside
https://musl.libc.org/releases/musl-1.2.5.tar.gz), committed unchanged. Musl
as a whole is licensed under the MIT licence stated in that file.

The committed binary contains the bytes `No error information` once. That is
musl's message for an unknown errno. The hit is evidence that musl text is
present. It is not proof that the binary is the Dockerfile's output, and it
does not identify the Alpine package revision.

`fixtures/busybox/candidates/` does not contain a committed BusyBox binary
(`fixtures/busybox/candidates/.gitignore`).

## Spleen 8x16 2.1.0

`raster/fonts/spleen-8x16.bdf` identifies itself as Spleen 8x16 2.1.0,
copyright 2018-2024 Frederic Cambus, BSD-2-Clause, SPDX `BSD-2-Clause`.
The licence text in the repository is `raster/fonts/LICENSE.spleen`.
`raster/src/font/spleen_8x16.rs` is generated from that BDF
(`cargo xtask gen-raster-font`). The BDF's SHA-256 is
`b2b05484ba4380c9c6854cc57637235a9fb039c65b5ba38a65289540f8fab7dc`,
which is the hash recorded in the generated file. No upstream release URL is
recorded in the BDF beyond https://www.cambus.net/.

## Noto Sans Regular 2.015

`raster/fonts/NotoSans-Regular.ttf` identifies itself (`name` table) as Noto Sans
Regular, version 2.015 (`2.015;GOOG;NotoSans-Regular`), copyright 2022 The Noto
Project Authors (https://github.com/notofonts/latin-greek-cyrillic), licensed under
the SIL Open Font License, Version 1.1. It declares no Reserved Font Name. The licence
text in the repository is `raster/fonts/OFL.noto-sans.txt`, which is `OFL.txt` from
https://github.com/notofonts/latin-greek-cyrillic, committed unchanged. The TTF is the
unhinted build from
https://github.com/notofonts/notofonts.github.io/blob/main/fonts/NotoSans/unhinted/ttf/NotoSans-Regular.ttf,
committed unchanged; its SHA-256 is
`f3961a9cde016d41a4879aecda1474d3a36d6bf54fa0e4643de029cc2248b0e8`, which is the hash
recorded in the generated file. `raster/src/font/noto_sans.rs` and
`raster/src/font/noto_sans_13.cov`, `noto_sans_26.cov` and `noto_sans_39.cov` are
bitmap strikes rasterised from that TTF (`cargo run -p clean-slate-raster --example
gen_ui_font`). They are a Modified Version of the Font Software under the OFL and
remain under the OFL, not the repository's `MIT OR Apache-2.0` licence. Noto is a
trademark of Google LLC.

## Noto Sans Bold 2.015

`raster/fonts/NotoSans-Bold.ttf` identifies itself (`name` table) as Noto Sans Bold,
version 2.015 (`2.015;GOOG;NotoSans-Bold`), copyright 2022 The Noto Project Authors
(https://github.com/notofonts/latin-greek-cyrillic), licensed under the SIL Open Font
License, Version 1.1, with the same licence text, `raster/fonts/OFL.noto-sans.txt`. It
declares no Reserved Font Name. The TTF is the unhinted build from
https://github.com/notofonts/notofonts.github.io/blob/main/fonts/NotoSans/unhinted/ttf/NotoSans-Bold.ttf,
committed unchanged; its SHA-256 is
`87cb2d84472a7d66da659ee47b6cdb9552326e8c128245231f191b6ac72529d9`, which is the hash
recorded in the generated file. The bold statics in `raster/src/font/noto_sans.rs` and
`raster/src/font/noto_sans_bold_13.cov`, `noto_sans_bold_26.cov` and
`noto_sans_bold_39.cov` are bitmap strikes rasterised from that TTF by the same
generator. They are a Modified Version of the Font Software under the OFL and remain
under the OFL, not the repository's `MIT OR Apache-2.0` licence.

## Unicode Character Database 18.0.0

`names/src/tables.rs` is generated by `names/tools/gen_tables.py` from
`UnicodeData.txt` and `DerivedNormalizationProps.txt` of the Unicode 18.0.0
Character Database, and
`names/tests/data/NormalizationTest-18.0.0-subset.txt` holds data lines of
that version's `NormalizationTest.txt`
(https://www.unicode.org/Public/18.0.0/ucd/; the SHA-256 of each file is
pinned in the script). They are under the Unicode License v3:

```text
UNICODE LICENSE V3

COPYRIGHT AND PERMISSION NOTICE

Copyright © 1991-2026 Unicode, Inc.

NOTICE TO USER: Carefully read the following legal agreement. BY
DOWNLOADING, INSTALLING, COPYING OR OTHERWISE USING DATA FILES, AND/OR
SOFTWARE, YOU UNEQUIVOCALLY ACCEPT, AND AGREE TO BE BOUND BY, ALL OF THE
TERMS AND CONDITIONS OF THIS AGREEMENT. IF YOU DO NOT AGREE, DO NOT
DOWNLOAD, INSTALL, COPY, DISTRIBUTE OR USE THE DATA FILES OR SOFTWARE.

Permission is hereby granted, free of charge, to any person obtaining a
copy of data files and any associated documentation (the "Data Files") or
software and any associated documentation (the "Software") to deal in the
Data Files or Software without restriction, including without limitation
the rights to use, copy, modify, merge, publish, distribute, and/or sell
copies of the Data Files or Software, and to permit persons to whom the
Data Files or Software are furnished to do so, provided that either (a)
this copyright and permission notice appear with all copies of the Data
Files or Software, or (b) this copyright and permission notice appear in
associated Documentation.

THE DATA FILES AND SOFTWARE ARE PROVIDED "AS IS", WITHOUT WARRANTY OF ANY
KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT OF
THIRD PARTY RIGHTS.

IN NO EVENT SHALL THE COPYRIGHT HOLDER OR HOLDERS INCLUDED IN THIS NOTICE
BE LIABLE FOR ANY CLAIM, OR ANY SPECIAL INDIRECT OR CONSEQUENTIAL DAMAGES,
OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS,
WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION,
ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THE DATA
FILES OR SOFTWARE.

Except as contained in this notice, the name of a copyright holder shall
not be used in advertising or otherwise to promote the sale, use or other
dealings in these Data Files or Software without prior written
authorization of the copyright holder.
```
