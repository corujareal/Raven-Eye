<div align="center">

[![English](assets/readme-lang/en.svg)](README.EN.md) [![Português](assets/readme-lang/pt.svg)](README.PT-BR.md)

<img src="assets/nightwatch-raven.svg" width="880" alt="RAVEN EYE // V7 BETA DRAFT">

# RAVEN EYE // V7 BETA DRAFT

**Authorized web assessment and reconnaissance — public beta not released**

![Runtime version](assets/hud-tech-version.svg)
![Python](assets/hud-tech-python.svg)
![Linux](assets/hud-tech-linux.svg)
[![GPL-3.0-only](assets/readme-lang/license.svg)](LICENSE)

![English documentation](assets/readme-lang/entry-en.svg)

[Language menu](README.md)

</div>

## Raven Eye // In action

[![Videos and demonstrations](assets/nightwatch-video.svg)](https://www.youtube.com/@corujareal.01/videos)

This card opens the maintainer's channel, not a specific demonstration. V7 groundwork was merged via [PR #7](https://github.com/corujareal/Raven-Eye/pull/7).

[Original banner](assets/banner.svg)

## English guide

![English — documentation](assets/section-en.svg)

Raven Eye is a terminal-based web assessment and reconnaissance tool for security students and practitioners working in owned labs or explicitly authorized engagements. It combines web mapping, optional integrations, local SQLite storage, reporting and runtime diagnostics. The V7 branch is a **draft for a future public beta**, not a published release. The runtime and package identify as 7.0.0; this is not a published release. The dedicated vulnerability scanner has been retired; historical reports remain readable. The async engine, optional headless rendering and real platform integrations remain in transition.

**Verified:** Linux x86-64 CI on Python 3.11–3.13 (including locked Rust sanitizer builds and Python fallback). **Observed:** EndeavourOS Python 3.14.10 local startup and a maintainer-reported successful user installation; no complete privileged-install or native-vault acceptance. The maintainer's `fe6cf7d` uninstall dry-run succeeded both with and without sudo, targeting the user installation without modifying files. **Current V7 scope:** Kali Linux, Debian and Ubuntu are the priority for native acceptance. Arch/EndeavourOS remains in maintenance scope; macOS remains experimental. Android/Termux support is discontinued and excluded from release acceptance; legacy code may remain temporarily for safe maintenance. **Pending:** native acceptance on each priority distribution, remaining credential-vault checks, privileged Linux installation/removal, and other platforms. See [CI at fe6cf7d](https://github.com/corujareal/Raven-Eye/actions/runs/47929038568), [Python/Rust audits](https://github.com/corujareal/Raven-Eye/actions/runs/47929038437) and [secret-history audit](https://github.com/corujareal/Raven-Eye/actions/runs/47929038268). The full offline suite passed 695 tests per Python version; the selected suite passed 461, including installer fixtures. These results do not establish native Termux or vault support.

Back up local data privately before upgrades. Do not force deletion of unrecognized installations, migrate old secrets automatically or remove live SQLite sidecars. See [draft beta notes](docs/V7_RELEASE_DRAFT.md), [local data policy](docs/LOCAL_DATA.md) and [changelog](CHANGELOG.md). Report ordinary bugs through [Issues](https://github.com/corujareal/Raven-Eye/issues) and security concerns via [SECURITY.md](SECURITY.md). Raven Eye v7.0.0's original code is licensed under [GNU GPL v3.0 only (GPL-3.0-only)](LICENSE). Third-party components retain their own licenses and notices; see [NOTICE](NOTICE) for scope and outstanding distribution checks.

### Installation reference

Python >=3.11 and <3.15 is declared; Rust and headless rendering are optional. No public V7 beta tag or package has been published. The following is a reference for an existing checkout, not an invitation to test the draft.

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
python RavenEye.py --help
python RavenEye.py doctor
```

Inspect installer destinations with `sh installer/install.sh --dry-run`. The full installer is `sh installer/install.sh`; on Kali/Debian/Ubuntu it does not automatically initiate APT transactions and prefers an existing Chromium or downloads the Playwright browser without system libraries. Other distributions may request sudo for packages; the script does not create or update a global wrapper. Run as a normal user. The uninstaller dry-run is `sh installer/uninstall.sh --dry-run`. Unknown files and unrecognized legacy installations are rejected; do not force removal. The CI fixtures verify that Python dependency installation failure preserves the previous installation.

### Optional API credentials

| Service | Official portal | Environment variable |
| --- | --- | --- |
| Shodan | [Account](https://account.shodan.io/) | SHODAN_API_KEY |
| VirusTotal | [API key](https://www.virustotal.com/gui/my-apikey) | VIRUSTOTAL_API_KEY |
| Censys | [Guide](https://docs.censys.com/reference/get-started) | CENSYS_API_KEY; optional CENSYS_ORGANIZATION_ID |
| Netlas | [Portal](https://app.netlas.io/) | NETLAS_API_KEY |
| LeakIX | [Portal](https://leakix.net/) | LEAKIX_API_KEY |
| Google CSE (legacy) | [Credentials](https://console.cloud.google.com/apis/credentials) | GOOGLE_CSE_API_KEY and GOOGLE_CSE_ID |

Google CSE is closed to new customers, with announced discontinuation on January 1, 2027 ([official notice](https://developers.google.com/custom-search/v1/overview)). Configure optional credentials via Settings → API keys or environment variables; never publish secrets. See [API integrations](docs/api-integrations.md), [environment example](.env.example), [local SearXNG](docs/searxng-docker.md), [platform acceptance](docs/V7_INSTALLER_ACCEPTANCE.md), [V7 foundation](docs/V7_FOUNDATION.md), [native Rust](native/README.md), and [development history](docs/DEVELOPMENT_HISTORY.md). Report bugs with sanitized diagnostics, SHA, platform and minimal reproduction; report security issues privately according to [SECURITY.md](SECURITY.md).

---

## License

Original project code is licensed under [GPL-3.0-only](LICENSE). See the scope notice: [NOTICE](NOTICE).

<div align="center">

[Support development](https://livepix.gg/corujareal) · [Coruja](https://github.com/corujareal) · [Language menu](README.md)

<img src="assets/footer.svg" width="880" alt="Coruja">

</div>
