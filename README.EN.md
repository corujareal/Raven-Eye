<div align="center">

<img src="assets/nightwatch-raven.svg" width="880" alt="RAVEN EYE // V7.0.0">

# RAVEN EYE // V7.0.0

Authorized web assessment and evidence organization

![version](assets/hud-tech-version.svg) ![python](assets/hud-tech-python.svg) ![linux](assets/hud-tech-linux.svg) [![GPL-3.0-only](assets/readme-lang/license.svg)](LICENSE)

[![Português](assets/readme-lang/switch-pt.svg)](README.PT-BR.md)

**[Official release v7.0.0](https://github.com/corujareal/Raven-Eye/releases/tag/v7.0.0)** · **[Documentation](DOCUMENTATION.EN.md)**

</div>

## Overview

Terminal-based modular tool for authorized web research, crawling, local reporting and environment diagnostics. Version 7.0.0 is publicly released as source code, with an optional native Rust extension and Python fallback. Precompiled native binaries are not included. The dedicated vulnerability scanner has been retired.

[Original project banner](assets/banner.svg) · [Maintainer videos](https://www.youtube.com/@corujareal.01/videos)

## Linux command compatibility

The normal installation provides `raven` in the user's `~/.local/bin`. For systems where sudo uses a separate PATH, an administrator may install the optional [system command adapter](installer/raven-system) after reviewing it. On Linux with util-linux, if `/usr/local/bin/raven` does not already exist, run from a trusted checkout:

```sh
sudo test ! -e /usr/local/bin/raven &&
sudo test ! -L /usr/local/bin/raven &&
sudo install -o root -g root -m 0755 installer/raven-system /usr/local/bin/raven
```

This adapter locates the default personal installation and **drops privileges before executing it**, even when called with `sudo raven`. It is not a root execution mode. It is installed and removed separately from the personal installer; no existing global launcher is overwritten by the command above.

## Documentation

Platform acceptance, installer behavior, optional integrations, local data protection and validation evidence.

[Open full technical guide](DOCUMENTATION.EN.md)

<div align="center">

[Support development](https://livepix.gg/corujareal)

<img src="assets/footer.svg" width="880" alt="Coruja">

</div>
