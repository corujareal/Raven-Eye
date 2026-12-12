<div align="center">

<img src="assets/nightwatch-raven.svg" alt="Raven Eye — corvo ASCII em uma noite chuvosa" width="1000">

[Banner original / Original banner](assets/banner.svg)

# RAVEN EYE // V7 BETA DRAFT

**SEE BEYOND THE SURFACE.**

**Beta em preparação / Beta in preparation:** distribuição inicial somente em código-fonte; interface EN/PT/ES/RU parcialmente localizada; Debian e Ubuntu ainda não validados manualmente no candidato. / Initial source-only distribution; partial EN/PT/ES/RU localization; Debian and Ubuntu manual candidate acceptance not yet validated.

![Runtime version](assets/hud-tech-version.svg)
![Python](assets/hud-tech-python.svg)
![Linux](assets/hud-tech-linux.svg)

**Auditoria web autorizada · reconhecimento · organização de evidências**

[Visão geral](#01--visão-geral) · [Plataformas](#02--plataformas-e-validação) · [Instalação](#03--instalação-e-atualização) · [API keys](#031--api-keys--credenciais-opcionais--optional-credentials) · [Demonstrações](#raven-eye--em-ação--in-action) · [Changelog](CHANGELOG.md) · [Licença](#05--licença-e-relatos) · [Segurança](SECURITY.md)

[![PORTUGUÊS](assets/hud-nav-pt.svg)](#documentação-em-português) [![ENGLISH](assets/hud-nav-en.svg)](#english-guide) [![PROFILE](assets/hud-nav-profile.svg)](https://github.com/corujareal)

</div>

> **BETA EM PREPARAÇÃO / BETA IN PREPARATION.** A fundação V7 foi integrada à `main` pelo [PR #7](https://github.com/corujareal/Raven-Eye/pull/7). A beta pública não foi publicada. Os metadados do pacote e o runtime identificam a versão 7.0.0; a linha V7 permanece em desenvolvimento, sem release publicada.

---

## Raven Eye // Em ação / In action

<div align="center">

[![CORUJA — vídeos e demonstrações](assets/nightwatch-video.svg)](https://www.youtube.com/@corujareal.01/videos)

[Canal do mantenedor / Maintainer's channel](https://www.youtube.com/@corujareal.01/videos)

</div>

Os links individuais de demonstrações do Raven Eye serão incluídos aqui quando estiverem disponíveis publicamente. / Individual Raven Eye demonstration links will be listed here once publicly available. Este cartão aponta para o canal, não para uma gravação específica.

---

## Documentação em português

![Português — documentação](assets/section-pt.svg)

## 01 // Visão geral

![VISÃO GERAL](assets/hud-section-01.svg)

O Raven Eye é uma ferramenta de terminal para estudantes de segurança, pesquisadores e profissionais que trabalham em laboratórios próprios ou avaliações web expressamente autorizadas. Reúne descoberta e organização de ativos, crawling, integrações opcionais, armazenamento SQLite, relatórios locais e diagnóstico do ambiente. A arquitetura modular Python está em transição; Rust é opcional e atua na sanitização do terminal, com fallback Python.

| Disponível nesta branch | Experimental ou em transição |
| --- | --- |
| Interface de terminal, relatórios TXT/JSON/HTML/Markdown/CSV/PDF, leitura de logs e Doctor | Engine assíncrona e renderização headless dependente do ambiente |
| Persistência SQLite, caches e configurações locais | Integração real de cofres em diferentes desktops; instalação com privilégios |
| Leitura de relatórios históricos e integrações opcionais | Limpeza de referências e dependências legadas do scanner aposentado |

O scanner de vulnerabilidades dedicado foi descontinuado nesta branch: os pontos de entrada aposentados recusam execução. Resultados históricos e heurísticos não são comprovação de vulnerabilidade. Não é uma certificação de segurança, nem substitui revisão humana.

## 02 // Plataformas e validação

![DIAGNÓSTICO LOCAL](assets/hud-section-10.svg)

| Ambiente | Evidência disponível |
| --- | --- |
| Linux x86-64 (Ubuntu CI), CPython 3.11–3.13 | Suíte integral e build Rust travado aprovados |
| EndeavourOS, CPython 3.14.10 | Inicialização, dependências, Doctor e navegação observados em relato local; instalação informada como bem-sucedida após preservar a antiga; em `fe6cf7d`, dry-run do desinstalador com e sem sudo aceitou o destino do usuário, sem alterações |
| Cofres Linux e instalação privilegiada | Testes automatizados com mocks/fixtures; persistência de chave observada localmente, mas backend, isolamento e ciclo completo não comprovados |
| Kali Linux, Debian e Ubuntu | Prioridades de aceitação; Debian e Ubuntu ainda não validados manualmente no candidato da beta; relatos Kali referem-se a revisões anteriores |
| Android/Termux | Suporte descontinuado na V7 por decisão do mantenedor; fora dos critérios de lançamento |
| macOS | Smoke nativo em CI histórico; instalação integral não validada |
| Windows e demais combinações | Não validados para esta beta |

**Escopo atual:** Kali Linux, Debian e Ubuntu são as prioridades. Arch/EndeavourOS permanece no escopo de manutenção; macOS mantém o escopo experimental existente. Não recomendamos novas instalações Android/Termux. As evidências anteriores permanecem históricas; a presença de código legado não implica suporte. Consulte [a matriz de aceitação](docs/V7_INSTALLER_ACCEPTANCE.md).

Requisito declarado: Python >=3.11 e <3.15. A extensão Rust e a renderização headless são opcionais. Não confunda disponibilidade de código com suporte verificado.

**Base de evidência funcional:** [`fe6cf7d`](https://github.com/corujareal/Raven-Eye/commit/fe6cf7da99f65100db6a1bf8a1c28c8cfb31d8ab). [CI integral e regressão](https://github.com/corujareal/Raven-Eye/actions/runs/47929038568): por Python 3.11–3.13, 695 aprovados, 3 skips e 9 avisos na suíte integral; 461 aprovados, 3 skips e 4 avisos na seleção. Os seis jobs passaram, incluindo build Rust travado, paridade/fallback, benchmark sintético e 70 casos do instalador coletados por versão. [Auditorias Python e Rust](https://github.com/corujareal/Raven-Eye/actions/runs/47929038437) e [histórico de segredos](https://github.com/corujareal/Raven-Eye/actions/runs/47929038268) aprovados. As fixtures cobrem caches CPython convencionais, dados desconhecidos e falha de pip com preservação da instalação anterior; não certificam a remoção real no EndeavourOS nem o cofre nativo. Resultados específicos desse SHA, não uma certificação geral.

## 03 // Instalação e atualização

![EXECUÇÃO](assets/hud-section-02.svg)

Não há tag ou pacote V7 beta publicado. Para consultar o histórico da integração à main, use o [PR #7](https://github.com/corujareal/Raven-Eye/pull/7). As instruções abaixo são a referência do código desta branch, não um convite de teste.

Em um checkout já obtido, a execução manual em ambiente virtual não modifica o Python do sistema:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
python RavenEye.py --help
python RavenEye.py doctor
```

O instalador oferece `sh installer/install.sh --dry-run` para inspecionar destinos. A instalação completa é `sh installer/install.sh` e não inicia transações APT automaticamente no Kali/Debian/Ubuntu: prefere Chromium existente e baixa o navegador Playwright sem instalar bibliotecas do sistema quando necessário. Se faltarem bibliotecas, instale-as separadamente. Outras distribuições podem solicitar sudo para pacotes; não cria nem atualiza wrapper global. Use o comando como usuário normal. Arquivos globais existentes são preservados. O desinstalador `sh installer/uninstall.sh --dry-run` apresenta a remoção proposta. Ele aceita caches CPython convencionais associados a fontes inventariadas, recusa dados desconhecidos e instalações antigas que não reconhece; não force a remoção. A falha de instalação de dependências Python preservou a versão anterior nas fixtures do CI.

Antes de atualizar, feche o programa, preserve os dados em backup privado, mantenha bancos e arquivos auxiliares consistentes e não sobrescreva o diretório antigo. Se uma instalação legada não for reconhecida, preserve-a separadamente e use um destino novo; não copie configurações com segredos nem apague os dados para contornar o bloqueio. Consulte as [notas de atualização da beta](docs/V7_RELEASE_DRAFT.md#atualização-e-preservação-de-dados) e a [política de dados locais](docs/LOCAL_DATA.md).

### 03.1 // API keys — credenciais opcionais / optional credentials

As integrações externas são opcionais. Acesse os portais oficiais abaixo com sua própria conta. / External integrations are optional; use your own account on the official portals below.

| Serviço / Service | Obter credencial / Get credentials | Variável / Variable |
| --- | --- | --- |
| Shodan | [Minha conta / Account](https://account.shodan.io/) | `SHODAN_API_KEY` |
| VirusTotal | [Minha API key](https://www.virustotal.com/gui/my-apikey) | `VIRUSTOTAL_API_KEY` |
| Censys Platform | [Personal Access Token — guia oficial](https://docs.censys.com/reference/get-started) | `CENSYS_API_KEY`; `CENSYS_ORGANIZATION_ID` (opcional / optional) |
| Netlas | [Portal — perfil / Profile](https://app.netlas.io/) · [Documentação](https://docs.netlas.io/api-reference/) | `NETLAS_API_KEY` |
| LeakIX | [Portal oficial / Account](https://leakix.net/) · [Documentação da API](https://docs.leakix.net/docs/api/) | `LEAKIX_API_KEY` |
| Google Custom Search (legado / legacy) | [Google Cloud — credenciais](https://console.cloud.google.com/apis/credentials) · [Programmable Search Engine](https://programmablesearchengine.google.com/) | `GOOGLE_CSE_API_KEY` e / and `GOOGLE_CSE_ID` |

> **Google CSE:** a Custom Search JSON API não aceita novos clientes e tem encerramento anunciado para 1º de janeiro de 2027. / Closed to new customers; scheduled discontinuation on January 1, 2027. [Aviso oficial / Official notice](https://developers.google.com/custom-search/v1/overview).

Configure as chaves no menu **Configurações → Chaves de API** ou por variáveis de ambiente. Não publique tokens em commits, relatórios ou capturas de tela. As permissões e cotas dependem de cada provedor. / Configure via **Settings → API keys** or environment variables. Never publish tokens; provider permissions and quotas vary.

Veja / See [integrações de API](docs/api-integrations.md), [política de dados locais](docs/LOCAL_DATA.md) e / and [exemplo de variáveis](.env.example). O SearXNG local não exige uma chave dos provedores acima; consulte / For local SearXNG see [SearXNG Docker](docs/searxng-docker.md).

## 04 // Documentação

![ARQUITETURA DURANTE A TRANSIÇÃO](assets/hud-section-16.svg)

| Referência | Conteúdo |
| --- | --- |
| [Notas da beta — rascunho](docs/V7_RELEASE_DRAFT.md) | Mudanças, atualização, riscos e pendências |
| [Changelog](CHANGELOG.md) | Resumo da linha V7 e histórico |
| [Fundação V7](docs/V7_FOUNDATION.md) | Registro técnico das revisões |
| [Dados locais](docs/LOCAL_DATA.md) | Credenciais, SQLite, logs, backups e retenção |
| [Instalador](docs/V7_INSTALLER_ACCEPTANCE.md) | Regras de preservação e limites das validações |
| [Rust opcional](native/README.md) | Lockfile, empacotamento e fallback |
| [Histórico de desenvolvimento](docs/DEVELOPMENT_HISTORY.md) | Registro anterior da linha 6.6.6; não representa o estado atual |

## 05 // Licença e relatos

- **Licença:** o código próprio do Raven Eye v7.0.0 é licenciado sob [GNU GPL v3.0 somente (GPL-3.0-only)](LICENSE). Componentes de terceiros mantêm suas licenças e avisos próprios. Consulte [NOTICE](NOTICE) para o escopo e as pendências de distribuição.
- **Bugs:** [GitHub Issues](https://github.com/corujareal/Raven-Eye/issues). Informe SHA, plataforma, passos mínimos e diagnóstico sanitizado. Não inclua credenciais, dados de terceiros ou logs brutos.
- **Falhas de segurança:** consulte [SECURITY.md](SECURITY.md) e a [área Security](https://github.com/corujareal/Raven-Eye/security) para o procedimento privado; não exponha detalhes exploráveis ou segredos em Issues públicas.

---

## English guide

![English — documentation](assets/section-en.svg)

Raven Eye is a terminal-based web assessment and reconnaissance tool for security students and practitioners working in owned labs or explicitly authorized engagements. It combines web mapping, optional integrations, local SQLite storage, reporting and runtime diagnostics. The V7 branch is a **draft for a future public beta**, not a published release. The runtime and package identify as 7.0.0; this is not a published release. The dedicated vulnerability scanner has been retired; historical reports remain readable. The async engine, optional headless rendering and real platform integrations remain in transition.

**Verified:** Linux x86-64 CI on Python 3.11–3.13 (including locked Rust sanitizer builds and Python fallback). **Observed:** EndeavourOS Python 3.14.10 local startup and a maintainer-reported successful user installation; no complete privileged-install or native-vault acceptance. The maintainer's `fe6cf7d` uninstall dry-run succeeded both with and without sudo, targeting the user installation without modifying files. **Current V7 scope:** Kali Linux, Debian and Ubuntu are the priority for native acceptance. Arch/EndeavourOS remains in maintenance scope; macOS remains experimental. Android/Termux support is discontinued and excluded from release acceptance; legacy code may remain temporarily for safe maintenance. **Pending:** native acceptance on each priority distribution, remaining credential-vault checks, privileged Linux installation/removal, and other platforms. See [CI at fe6cf7d](https://github.com/corujareal/Raven-Eye/actions/runs/47929038568), [Python/Rust audits](https://github.com/corujareal/Raven-Eye/actions/runs/47929038437) and [secret-history audit](https://github.com/corujareal/Raven-Eye/actions/runs/47929038268). The full offline suite passed 695 tests per Python version; the selected suite passed 461, including installer fixtures. These results do not establish native Termux or vault support.

Back up local data privately before upgrades. Do not force deletion of unrecognized installations, migrate old secrets automatically or remove live SQLite sidecars. See [draft beta notes](docs/V7_RELEASE_DRAFT.md), [local data policy](docs/LOCAL_DATA.md) and [changelog](CHANGELOG.md). Report ordinary bugs through [Issues](https://github.com/corujareal/Raven-Eye/issues) and security concerns via [SECURITY.md](SECURITY.md). Raven Eye v7.0.0's original code is licensed under [GNU GPL v3.0 only (GPL-3.0-only)](LICENSE). Third-party components retain their own licenses and notices; see [NOTICE](NOTICE) for scope and outstanding distribution checks.

---

<div align="center">

**SUPPORT // DEVELOPMENT**

Apoie voluntariamente o desenvolvimento e a manutenção deste projeto. / Voluntarily support the development and maintenance of this project.

[![LivePix — Support Development](https://img.shields.io/badge/LIVEPIX-SUPPORT_DEVELOPMENT-C40233?style=for-the-badge&labelColor=101014)](https://livepix.gg/corujareal)

</div>

---

<div align="center">

[![Coruja — Observe. Understand. Adapt.](assets/footer.svg)](https://github.com/corujareal)

[Back to top / Voltar ao início](#readme)

</div>
