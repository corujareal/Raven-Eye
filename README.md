<div align="center">

<img src="assets/banner.svg" alt="RAVEN EYE" width="880">

# RAVEN EYE // V7 BETA DRAFT

**SEE BEYOND THE SURFACE.**

![Runtime version](assets/hud-tech-version.svg)
![Python](assets/hud-tech-python.svg)
![Linux](assets/hud-tech-linux.svg)

**Auditoria web autorizada · reconhecimento · organização de evidências**

[Visão geral](#01--visão-geral) · [Plataformas](#02--plataformas-e-validação) · [Instalação](#03--instalação-e-atualização) · [Changelog](CHANGELOG.md) · [Licença](#05--licença-e-relatos) · [Segurança](SECURITY.md)

[![PORTUGUÊS](assets/hud-nav-pt.svg)](#documentação-em-português) [![ENGLISH](assets/hud-nav-en.svg)](#english-guide) [![PROFILE](assets/hud-nav-profile.svg)](https://github.com/corujareal)

</div>

> **BETA EM PREPARAÇÃO / BETA IN PREPARATION.** Esta branch faz parte do [PR #7](https://github.com/corujareal/Raven-Eye/pull/7), ainda em rascunho. A beta pública não foi publicada. O banner, os metadados do pacote e o runtime ainda identificam a versão 6.6.6; V7 é a linha de desenvolvimento, não uma versão lançada.

---

## Documentação em português

![Português — documentação](assets/section-pt.svg)

## 01 // Visão geral

![VISÃO GERAL](assets/hud-section-01.svg)

O Raven Eye é uma ferramenta de terminal para estudantes de segurança, pesquisadores e profissionais que trabalham em laboratórios próprios ou avaliações web expressamente autorizadas. Reúne descoberta e organização de ativos, crawling, integrações opcionais, armazenamento SQLite, relatórios locais e diagnóstico do ambiente. A arquitetura modular Python está em transição; Rust é opcional e atua na sanitização do terminal, com fallback Python.

| Disponível nesta branch | Experimental ou em transição |
| --- | --- |
| Interface de terminal, relatórios TXT/JSON/HTML/Markdown/CSV/PDF, leitura de logs e Doctor | Engine assíncrona e renderização headless dependente do ambiente |
| Persistência SQLite, caches e configurações locais | Integração real de cofres em diferentes desktops; instalação com privilégios e Termux nativo |
| Leitura de relatórios históricos e integrações opcionais | Limpeza de referências e dependências legadas do scanner aposentado |

O scanner de vulnerabilidades dedicado foi descontinuado nesta branch: os pontos de entrada aposentados recusam execução. Resultados históricos e heurísticos não são comprovação de vulnerabilidade. Não é uma certificação de segurança, nem substitui revisão humana.

## 02 // Plataformas e validação

![DIAGNÓSTICO LOCAL](assets/hud-section-10.svg)

| Ambiente | Evidência disponível |
| --- | --- |
| Linux x86-64 (Ubuntu CI), CPython 3.11–3.13 | Suíte integral e build Rust travado aprovados |
| EndeavourOS, CPython 3.14.10 | Inicialização, dependências, Doctor e navegação observados em relato local; instalação posteriormente informada como bem-sucedida após preservar a antiga |
| Cofres Linux e instalação privilegiada | Testes automatizados com mocks/fixtures; persistência de chave observada localmente, mas backend, isolamento e ciclo completo não comprovados |
| Android/Termux nativo | Experimental; caminho estático previsto, teste em Android ainda pendente |
| Windows, macOS e demais combinações | Não validados para esta beta |

Requisito declarado: Python >=3.11 e <3.15. A extensão Rust e a renderização headless são opcionais. Não confunda disponibilidade de código com suporte verificado.

**Base de evidência:** [`7b2bb10`](https://github.com/corujareal/Raven-Eye/commit/7b2bb107d73ad1c6e95c23fb623bf83903bbb648), anterior a esta revisão documental. [CI integral](https://github.com/corujareal/Raven-Eye/actions/runs/47921564397): 684 testes aprovados por versão Python, zero falhas e três skips antes da extensão; 450 selecionados e 31 nativos aprovados por versão. [Auditoria Python](https://github.com/corujareal/Raven-Eye/actions/runs/47921579235/job/146985721895) · [RustSec](https://github.com/corujareal/Raven-Eye/actions/runs/47921579235/job/146985721320) · [Histórico de segredos](https://github.com/corujareal/Raven-Eye/actions/runs/47921579343). Esses resultados se aplicam ao SHA indicado, não certificam toda plataforma nem todos os fluxos.

## 03 // Instalação e atualização

![EXECUÇÃO](assets/hud-section-02.svg)

Não há tag ou pacote V7 beta publicado. Para consultar a branch de desenvolvimento, use o [PR #7](https://github.com/corujareal/Raven-Eye/pull/7). As instruções abaixo são a referência do código desta branch, não um convite de teste.

Em um checkout já obtido, a execução manual em ambiente virtual não modifica o Python do sistema:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
python RavenEye.py --help
python RavenEye.py doctor
```

O instalador oferece `sh installer/install.sh --dry-run` para inspecionar destinos. A instalação completa é `sh installer/install.sh` e pode solicitar sudo para bibliotecas ou wrapper global; privilégios reais ainda não foram validados nesta linha. O desinstalador `sh installer/uninstall.sh --dry-run` apresenta a remoção proposta. Ele recusa dados desconhecidos e instalações antigas que não reconhece; não force a remoção.

Antes de atualizar, feche o programa, preserve os dados em backup privado, mantenha bancos e arquivos auxiliares consistentes e não sobrescreva o diretório antigo. Se uma instalação legada não for reconhecida, preserve-a separadamente e use um destino novo; não copie configurações com segredos nem apague os dados para contornar o bloqueio. Consulte as [notas de atualização da beta](docs/V7_RELEASE_DRAFT.md#atualização-e-preservação-de-dados) e a [política de dados locais](docs/LOCAL_DATA.md).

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

- **Licença:** ainda não há arquivo LICENSE nem licença declarada nos metadados do repositório. A escolha cabe ao mantenedor. A disponibilidade pública do código não concede automaticamente direitos de redistribuição, modificação ou uso comercial; não apresentamos esta beta como software com licença aberta definida.
- **Bugs:** [GitHub Issues](https://github.com/corujareal/Raven-Eye/issues). Informe SHA, plataforma, passos mínimos e diagnóstico sanitizado. Não inclua credenciais, dados de terceiros ou logs brutos.
- **Falhas de segurança:** consulte [SECURITY.md](SECURITY.md) e a [área Security](https://github.com/corujareal/Raven-Eye/security) para o procedimento privado; não exponha detalhes exploráveis ou segredos em Issues públicas.

---

## English guide

![English — documentation](assets/section-en.svg)

Raven Eye is a terminal-based web assessment and reconnaissance tool for security students and practitioners working in owned labs or explicitly authorized engagements. It combines web mapping, optional integrations, local SQLite storage, reporting and runtime diagnostics. The V7 branch is a **draft for a future public beta**, not a published release. The runtime and package still identify as 6.6.6. The dedicated vulnerability scanner has been retired; historical reports remain readable. The async engine, optional headless rendering and real platform integrations remain in transition.

**Verified:** Linux x86-64 CI on Python 3.11–3.13 (including locked Rust sanitizer builds and Python fallback). **Observed:** EndeavourOS Python 3.14.10 local startup and a maintainer-reported successful user installation; no complete privileged-install or native-vault acceptance. **Pending:** native Android/Termux, full real credential-vault lifecycle, privileged Linux installation/removal, and other platforms. See the [evidence baseline](https://github.com/corujareal/Raven-Eye/actions/runs/47921564397), [Rust audit](https://github.com/corujareal/Raven-Eye/actions/runs/47921579235/job/146985721320), [Python audit](https://github.com/corujareal/Raven-Eye/actions/runs/47921579235/job/146985721895) and [secret-history audit](https://github.com/corujareal/Raven-Eye/actions/runs/47921579343).

Back up local data privately before upgrades. Do not force deletion of unrecognized installations, migrate old secrets automatically or remove live SQLite sidecars. See [draft beta notes](docs/V7_RELEASE_DRAFT.md), [local data policy](docs/LOCAL_DATA.md) and [changelog](CHANGELOG.md). Report ordinary bugs through [Issues](https://github.com/corujareal/Raven-Eye/issues) and security concerns via [SECURITY.md](SECURITY.md). No license has been declared; public visibility is not an open-source license.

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
