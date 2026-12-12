# Raven Eye V7 — notas da beta pública (rascunho)

## Escopo da beta — decisão do mantenedor (12 de dezembro de 2026)

- Aceitar a localização parcial existente em EN (padrão), PT, ES e RU. A tradução integral das telas legadas, ajuda CLI e instalador fica fora da primeira beta; revisão visual e linguística completa permanece pendente.
- Debian e Ubuntu: instalação manual do candidato não validada; não anunciar suporte certificado. Kali e EndeavourOS têm relatos de aceitação em revisões anteriores. macOS experimental; Android/Termux descontinuado.
- Distribuição inicial exclusivamente em código-fonte, sem anexar wheels, binários nativos ou dependências pré-empacotadas. Preservar LICENSE, NOTICE, textos de terceiros e lockfile Rust. A extensão nativa continua opcional.
- Retirar `examples/sample_report.pdf` da árvore candidata e dos arquivos de distribuição, por proveniência não confirmada; histórico Git preservado. O TXT de exemplo legado permanece identificado como material histórico da v6.6.6.
- Confirmar o conteúdo e SHA-256 do arquivo efetivamente destinado à distribuição, revisar os avisos aplicáveis e obter aprovação de publicação após essa conferência. Não confundir CI com auditoria independente. Nenhuma publicação é realizada nesta alteração.

## Evidências anteriores — 12 de dezembro de 2026

**Versão interna: 7.0.0. PRs #8 e #9 integrados; release ainda não publicada.**

Baseline das evidências: [d7139d21](https://github.com/corujareal/Raven-Eye/commit/d7139d21cdaab64327aedf097f854e071a3c17fc). O [PR #8](https://github.com/corujareal/Raven-Eye/pull/8) integrou a fundação híbrida; o [PR #9](https://github.com/corujareal/Raven-Eye/pull/9) integrou a preparação documental e a inspeção de pacotes. O mantenedor relatou mais de quatro horas de validação manual de instalação e portabilidade; esse relato não substitui evidência individual de cada ambiente ou teste.

| Verificação pós-merge | Evidência |
| --- | --- |
| Regressão de segurança | [6/6 jobs aprovados](https://github.com/corujareal/Raven-Eye/actions/runs/48900144766); em cada suíte offline Python 3.11, 3.12 e 3.13: 1.176 aprovados, 3 skips, 5 avisos |
| Dependências Python e Rust | [2/2 jobs aprovados](https://github.com/corujareal/Raven-Eye/actions/runs/48900144925) |
| Histórico de segredos | [1/1 job aprovado](https://github.com/corujareal/Raven-Eye/actions/runs/48900144820) |
| Portabilidade nativa | [5/5 jobs aprovados](https://github.com/corujareal/Raven-Eye/actions/runs/48900144876); smoke tests Linux x86_64/ARM e macOS Intel/ARM, não certificação de suporte integral |
| Inspeção de distribuição | [2/2 jobs aprovados](https://github.com/corujareal/Raven-Eye/actions/runs/48900144830) |

Total: 5 workflows e 16 jobs aprovados nesse SHA. As três suítes offline somam 3.528 execuções aprovadas, 9 skips e 15 avisos, não contagens de testes distintos.

### Licenciamento e distribuição

O código e materiais próprios abrangidos pela autorização do mantenedor estão sob GPL-3.0-only. Consulte [LICENSE](../LICENSE) e [NOTICE](../NOTICE). Os metadados de Python e Rust declaram a mesma licença; a extensão Rust conserva a versão interna 0.1.0. Componentes de terceiros conservam suas licenças e avisos.

| Pacote temporário inspecionado | Entradas | SHA-256 |
| --- | ---: | --- |
| [ZIP de fonte](https://github.com/corujareal/Raven-Eye/actions/runs/48900144830/job/150388789589) | 346 | `eb74aebc0d394345538b890213e8cda4cad716119e1bb29f0f4f4e5e398a5e72` |
| [Wheel Python 7.0.0](https://github.com/corujareal/Raven-Eye/actions/runs/48900144830/job/150388789589) | 129 | `1efa81edf778fc25fe1d89930a775c79027cb7cde57ac54726e3ee442a4f2d81` |
| [Wheel Rust 0.1.0, Linux x86_64, CPython 3.13](https://github.com/corujareal/Raven-Eye/actions/runs/48900144830/job/150388790078) | 20 | `a5fff31539ea785c64e9c28d2f2d003d25543e610b6280807c7c53b78e0b63f8` |

O CI conferiu os avisos do projeto e os metadados de licença, inventariou 14 crates travados e verificou os hashes de 10 textos legais de terceiros. O inventário Rust está em [native/THIRD_PARTY_LICENSES](../native/THIRD_PARTY_LICENSES/). Os hashes acima são de builds temporários, não de arquivos disponibilizados para download; não se aplicam automaticamente a outros builds ou plataformas.

A triagem textual dos 16 SVGs em assets/ não detectou scripts, atributos de eventos, imagens ou fontes incorporadas, imports de CSS ou referências externas; os históricos por caminho retornaram commits associados a corujareal. Não é validação XML completa nem prova de titularidade. O PDF de exemplo tinha proveniência não confirmada e é removido da árvore candidata nesta revisão. A exclusão não comprova autoria ou direitos sobre outros materiais.

Antes de publicar:

- Confirmar os direitos dos materiais efetivamente distribuídos e preservar os avisos aplicáveis; o PDF legado deve estar ausente.
- Manter o escopo aprovado de distribuição inicial em código-fonte; não anexar wheels ou binários.
- Inspecionar e calcular checksums dos arquivos efetivamente destinados à publicação, no SHA final. Se forem distribuídos binários, verificar os componentes incorporados por plataforma e as obrigações de disponibilização do código-fonte correspondente.
- Registrar a revisão independente de segurança e as limitações restantes. Auditoria de vulnerabilidades não equivale à auditoria de licenças.
- Confirmar os artefatos finais e a autorização de publicação. Nenhuma tag, pacote público ou release é criada por esta atualização.

Os registros seguintes são históricos, preservados para rastreabilidade. Declarações antigas de PR em rascunho, licença ausente ou plataforma pendente representam o estado na data registrada, não o estado atual. Esta atualização documental não herda automaticamente a aprovação do SHA testado.

---

## Histórico de preparação

**SEE BEYOND THE SURFACE.**

Estado: **não publicada**. Texto preparado para uma futura apresentação; nenhum número de beta definitivo, tag, pacote ou release foi criado. A linha de desenvolvimento V7 utiliza a versão interna 7.0.0. Referência funcional validada: [`fe6cf7da99f65100db6a1bf8a1c28c8cfb31d8ab`](https://github.com/corujareal/Raven-Eye/commit/fe6cf7da99f65100db6a1bf8a1c28c8cfb31d8ab), [PR #7](https://github.com/corujareal/Raven-Eye/pull/7).

## Escopo de plataformas — decisão do mantenedor (2026-12-11)

Priorizar a aceitação nativa de Kali Linux, Debian e Ubuntu em ambientes descartáveis. Manter Arch/EndeavourOS no escopo de manutenção e macOS no escopo experimental existente. Descontinuar suporte Android/Termux: não é requisito da beta, não retomar compilação ou testes Android. Registros históricos abaixo não equivalem a suporte atual. A remoção de caminhos de instalação específicos exige revisão separada, preservando desinstalação segura e dados de instalações legadas. Nenhum novo teste, mudança de runtime, merge ou release é autorizado por esta atualização documental.

## Principais mudanças

- Fundação modular Python com extensão Rust/PyO3 opcional dedicada à sanitização do terminal; equivalência Unicode e fallback Python testados. `native/Cargo.lock` versionado, build travado e PyO3 atualizado para 0.29.3 após alertas RustSec.
- Scanner dedicado aposentado: os pontos de entrada descontinuados falham explicitamente; relatórios históricos continuam legíveis. Permanecem referências e dependências compartilhadas legadas.
- Configurações JSON/YAML mais estritas, gravação privada e atômica, proteção contra credenciais conhecidas em JSON e URLs de proxy/SearXNG; cofre nativo quando disponível, fallback somente em sessão.
- SQLite, arquivos auxiliares, caches locais e diretórios de retenção com verificações POSIX de propriedade, tipo, permissões e links.
- Exportadores, logs rotativos, paginador e diagnósticos de manutenção mais protegidos; preservação de dados existentes, verificações de instalação/desinstalação e rollback.
- Identidade visual, ASCII arts e lema preservados.

## Atualização e preservação de dados

Não existe upgrade publicado para a V7. Este é o procedimento documental para quando a beta for disponibilizada:

1. Feche Raven Eye e todas as conexões SQLite. Preserve a instalação e os dados em um backup privado: configurações, `.env`, bancos e seus arquivos auxiliares, relatórios, logs, listas importadas e checkpoints. Nunca exclua WAL/journal isoladamente.
2. Use um checkout novo ou destino separado. Inspecione `sh installer/install.sh --dry-run` antes de instalar. Não execute como root por padrão. O instalador pode solicitar privilégios para componentes de sistema, mas não cria nem atualiza wrapper global. Arquivos globais existentes são preservados; a remoção legada permanece separada e não validada com privilégios reais.
3. Se a versão antiga não for reconhecida, não force a instalação nem a desinstalação. Preserve o diretório anterior em um local privado separado (sem sobrescrever outro backup) e use um destino limpo; o mantenedor relatou sucesso após essa intervenção. Não é migração automática nem prova de preservação integral.
4. Revise as configurações antigas manualmente em editor local confiável; não copie chaves Base64, senhas embutidas em URLs ou tokens para o novo JSON. Use variáveis de ambiente ou o cofre quando disponível. Sem cofre, as chaves inseridas no menu ficam na sessão. Arquivos antigos inseguros podem bloquear o salvamento; não são alterados automaticamente. Rotacione credenciais previamente expostas quando necessário.
5. Confira somente o diagnóstico local e a identificação da versão. Para voltar à versão anterior, preserve primeiro os dados novos, mantenha os conjuntos de dados separados e restaure manualmente o backup consistente; não há garantia de downgrade automático de esquema.

Referências: [LOCAL_DATA.md](LOCAL_DATA.md), [V7_INSTALLER_ACCEPTANCE.md](V7_INSTALLER_ACCEPTANCE.md). Não compartilhe backups ou logs brutos.

## Evidências já realizadas

Todos os links abaixo são de execuções existentes, não de uma nova rodada. O SHA funcional é `fe6cf7d`; a revisão documental não equivale a uma nova execução dos testes.

| Verificação | Evidência e alcance |
| --- | --- |
| Linux Ubuntu, CPython 3.11–3.13 | [6/6 jobs](https://github.com/corujareal/Raven-Eye/actions/runs/47929038568); 695 aprovados, zero falhas, 3 skips antes de instalar Rust por versão |
| Regressão selecionada e nativa | 461 aprovados/3 skips na seleção por versão; etapas nativas de paridade, fallback e benchmark concluídas com sucesso no mesmo CI |
| Dependências Python | [Auditoria aprovada](https://github.com/corujareal/Raven-Eye/actions/runs/47929038437/job/147012163177) no SHA indicado |
| RustSec | [Auditoria do lockfile aprovada](https://github.com/corujareal/Raven-Eye/actions/runs/47929038437/job/147012162824) no SHA funcional; sem alerta bloqueante reportado pelo job. |
| Histórico de segredos | [Auditoria aprovada](https://github.com/corujareal/Raven-Eye/actions/runs/47929038268) no SHA indicado |
| Cofre e instalador | [Fixtures de credenciais](https://github.com/corujareal/Raven-Eye/actions/runs/47908918577) e [fixtures de instalação/rollback](https://github.com/corujareal/Raven-Eye/actions/runs/47918502295); não certificam os serviços reais |
| EndeavourOS, Python 3.14.10 | Relato local: dependências, Doctor, menus e inicialização funcionando; instalação informada como bem-sucedida após separar a anterior. Persistência aparente da chave entre execuções, mas backend, isolamento e ausência de segredo em saídas não comprovados. Em `fe6cf7d`, dry-run de desinstalação com e sem sudo aceitou os caminhos do usuário e informou que nenhum arquivo foi alterado. Remoção real não demonstrada. Não equivale à matriz integral do CI. |

O hash do Cargo.lock aprovado é `edacb10eef482b537af18d424b2e4e26b8d75f2be499eb6ccde39b591e8cfdbd`. As auditorias são pontuais: não garantem ausência de vulnerabilidades futuras. O aviso de dependência retirada do registro do próprio auditor (`pin-project-lite 0.2.17`) não pertence ao lock da extensão. Versões travadas não demonstram reprodução byte a byte. As contagens entre suítes contêm repetições; não representam cobertura percentual.

## Limitações conhecidas e pendências existentes

- KWallet/Secret Service real: backend, recuperação/remoção verificadas em perfil descartável, ausência em JSON/logs e fallback sem serviço ainda pendentes.
- Linux: preservação de dados, instalação/desinstalação e wrapper com privilégios reais ainda não validados integralmente. Um destino antigo não reconhecido pode bloquear tanto instalação quanto desinstalação. Rollback não cobre transações de gerenciadores de pacotes.
- Android/Termux: descontinuado e fora dos critérios de lançamento. Kali, Debian e Ubuntu exigem aceitação nativa individual; macOS permanece experimental, Windows e ACLs não validados.
- Redação heurística não identifica segredos arbitrários, campos desconhecidos ou conteúdo sensível em caminhos de URL. Backups e logs históricos podem conter dados brutos; PDFs copiados não são sanitizados. Guardas POSIX não eliminam corridas hostis de filesystem nem fornecem criptografia.
- Diagnósticos locais anteriores registraram linhas de progresso sobrepostas, classificação imprecisa de falhas de DNS e indicação de conclusão sem coleta bem-sucedida. Não houve correção ou validação nova nesta rodada.
- Permanecem referências do scanner aposentado, revisão residual documentada e artefatos históricos da versão 6.6.6. Não declarar versão final nem produção certificada.
- Licença não declarada; seleção explícita pelo mantenedor antes de apresentar o projeto como open source. Canal privado de segurança: ver [SECURITY.md](../SECURITY.md); disponibilidade do formulário privado não foi confirmada.

## Relatos

[Issues](https://github.com/corujareal/Raven-Eye/issues) para bugs comuns; [SECURITY.md](../SECURITY.md) para possíveis vulnerabilidades. Inclua versão/SHA, ambiente e evidências mínimas sanitizadas. Não publique dados sensíveis.

Rascunho documental apenas. Não é lançamento, convite a testadores, autorização para merge ou tag.

### Installer usability correction

A maintainer-reported normal run on EndeavourOS produced uninventoried Python caches and blocked uninstall. The installer/launcher now suppress implicit bytecode generation and accept only conventional cache artifacts associated with inventoried source files; unknown data remains blocked. The source packaging step excludes local runtime directories under installer/, reports inaccessible source paths clearly, and refuses invocation through sudo. No change to network functionality; a DNS failure still requires recovery of the local network. CI at `fe6cf7d` passed all six regression jobs and both audit workflows. The synthetic installer fixtures cover cache removal, refusal of unknown files and links, and preservation of old source/vendor data on pip failure. Native Termux, a real vault lifecycle and actual privileged removal remain unverified. These are limitations of platform acceptance, not evidence of a regression in the Linux CI.

## Atualização das evidências — PR #8, 3493cc8 (8 de dezembro de 2026)

Esta seção complementa a referência histórica acima; não substitui os
critérios de aceitação da versão final. A [PR #8](https://github.com/corujareal/Raven-Eye/pull/8)
permanece em rascunho. A versão interna é 7.0.0.

| Plataforma | Evidência disponível | Aceitação integral |
| --- | --- | --- |
| Ubuntu, Python 3.11–3.13 | [Seis jobs de regressão aprovados](https://github.com/corujareal/Raven-Eye/actions/runs/47965500729); suíte completa 3.12: 906 aprovados, 3 skips, 9 avisos | Instalação real, cofre e remoção privilegiada pendentes |
| Ubuntu, Python 3.14 | [Smoke nativo e fallback aprovados](https://github.com/corujareal/Raven-Eye/actions/runs/47965500683) | Suíte completa e instalação pendentes |
| macOS, Python 3.13–3.14 | Mesmo smoke nativo e fallback aprovado; ARM64 confirmado na execução anterior | Suíte completa, instalador e cofre pendentes |
| Debian 13 | Smoke Python isolado em revisão anterior; sem compilação Rust local | Aceitação integral pendente |
| Arch/EndeavourOS | Relato histórico do mantenedor descrito acima | Aceitação da revisão atual pendente |
| Termux Android | Evidência histórica incompleta; fixtures Linux não equivalem a execução Android/Bionic | Fora do escopo atual |

[A auditoria de dependências](https://github.com/corujareal/Raven-Eye/actions/runs/47965500747)
e [a auditoria de histórico de segredos](https://github.com/corujareal/Raven-Eye/actions/runs/47965500815)
também foram aprovadas nesse SHA; não substituem uma auditoria integral.
O seletor EN/PT/ES/RU está implementado, mas a localização integral ainda
não foi concluída (ver [LANGUAGES.md](LANGUAGES.md)). A proteção CSV
compartilhada permanece Python; o candidato Rust tem equivalência validada,
mas ganhos de serialização inconsistentes entre versões de Python
(ver [native/README.md](../native/README.md)). A versão estável, a escolha
da licença e a aceitação real das plataformas continuam pendentes.


## Atualização das evidências — PR #8, 8567dd2 (8 de dezembro de 2026)

- [Regressão](https://github.com/corujareal/Raven-Eye/actions/runs/47971224742): seis jobs aprovados, Python 3.11–3.13 em Ubuntu. Suíte completa Python 3.12: 946 aprovados, 3 skips, 9 avisos.
- [Portabilidade nativa](https://github.com/corujareal/Raven-Eye/actions/runs/47971224749): três jobs aprovados, Ubuntu Python 3.14 e macOS Python 3.13–3.14; não equivale à validação integral da aplicação.
- [Dependências](https://github.com/corujareal/Raven-Eye/actions/runs/47971224740) e [histórico de segredos](https://github.com/corujareal/Raven-Eye/actions/runs/47971224869): aprovados nesse SHA.
- Catálogo EN/PT/ES/RU: 190 chaves nesse SHA; testes de renderização e preservação de campos aprovados. A tradução integral ainda é pendente.

As pendências de aceitação real de Termux, Arch/EndeavourOS, Debian, macOS, cofre, instalação/desinstalação e escolha de licença descritas acima continuam abertas. Esta atualização não autoriza merge nem publicação de versão estável.


## Atualização das evidências — PR #8, 371c12b (8 de dezembro de 2026)

- [Regressão](https://github.com/corujareal/Raven-Eye/actions/runs/47976400576): seis jobs aprovados, suíte completa Python 3.12: 968 aprovados, 3 skips, 9 avisos.
- [Portabilidade](https://github.com/corujareal/Raven-Eye/actions/runs/47976400570), [dependências](https://github.com/corujareal/Raven-Eye/actions/runs/47976400656) e [histórico de segredos](https://github.com/corujareal/Raven-Eye/actions/runs/47976400553): aprovados nesse SHA.
- Doctor e smoke do Termux possuem seleção de idioma; o Doctor neutraliza controles de terminal na saída textual. JSON permanece independente do idioma e preserva o resultado estruturado.
- A próxima matriz de smoke acrescenta Ubuntu 24.04 ARM64 e macOS 15 Intel com Python 3.13. Resultados novos ainda não confirmados. Os testes não equivalem à aceitação integral em Android/Termux ou macOS.

A versão interna é 7.0.0. A licença, localização integral, aceite real nas plataformas e publicação estável continuam pendentes.


## Atualização das evidências — PR #8, bd02aa4 (8 de dezembro de 2026)

- [Portabilidade nativa](https://github.com/corujareal/Raven-Eye/actions/runs/48035495099): cinco jobs aprovados, incluindo Ubuntu 24.04 ARM64 (Linux aarch64, Python 3.13.18) e macOS 15 Intel (Darwin x86_64, Python 3.13.15). Ambos compilaram, instalaram e validaram o wheel nativo; fallback Python também aprovado.
- [Regressão](https://github.com/corujareal/Raven-Eye/actions/runs/48035495245): seis jobs aprovados; 968 testes aprovados, 3 skips, 9 avisos em Python 3.12.
- Linux ARM64 não certifica Android/Termux. Os smoke tests de macOS não certificam instalação integral. Permanecem pendentes os demais critérios de aceitação da V7.


## Atualização das evidências — PR #8, cb07f17 (8 de dezembro de 2026)

- [Regressão](https://github.com/corujareal/Raven-Eye/actions/runs/48038436105): seis jobs aprovados, suíte completa Python 3.12: 990 aprovados, 3 skips, 9 avisos. A falha intermediária de quatro asserções de layout do Doctor em `63d154e` foi corrigida sem remover as verificações de sanitização.
- [Histórico de segredos](https://github.com/corujareal/Raven-Eye/actions/runs/48038436031): aprovado. Portabilidade e dependências desse SHA ainda não confirmadas no momento do registro.
- O diagnóstico de diretório pai SQLite é somente leitura e não garante inicialização do banco. A aceitação real das plataformas, licença e localização integral continuam pendentes.


## Atualização das evidências — PR #8, 91f98fd (8 de dezembro de 2026)

Esta era a referência automatizada integralmente aprovada naquele momento; veja as referências subsequentes abaixo. O SHA testado é [91f98fd69d906e27e68465674d128530d2880e70](https://github.com/corujareal/Raven-Eye/commit/91f98fd69d906e27e68465674d128530d2880e70), não o commit documental que registra estes resultados.

| Verificação | Evidência |
| --- | --- |
| Regressão Ubuntu, Python 3.11–3.13 | [6/6 jobs aprovados](https://github.com/corujareal/Raven-Eye/actions/runs/48042090751); [suíte completa Python 3.12](https://github.com/corujareal/Raven-Eye/actions/runs/48042090751/job/147393742706): 1.057 aprovados, 3 skips, 9 avisos |
| Portabilidade nativa | [5/5 jobs aprovados](https://github.com/corujareal/Raven-Eye/actions/runs/48042090768): Ubuntu Python 3.14, Ubuntu ARM64 Python 3.13, macOS Python 3.13–3.14 e macOS Intel Python 3.13; smoke Python e Rust, não instalação integral |
| Auditoria de dependências | [Aprovada](https://github.com/corujareal/Raven-Eye/actions/runs/48042090887) |
| Auditoria de histórico de segredos | [Aprovada](https://github.com/corujareal/Raven-Eye/actions/runs/48042090722) |

A localização ganhou verificações de integridade do catálogo e de referências explícitas nas interfaces selecionadas. O diagnóstico local ganhou saída JSON completa e a opção reduzida `--shareable-json` no smoke do Termux; esta última utiliza um esquema fixo, sem caminhos e strings livres. A localização integral ainda não foi concluída; o backend CSV padrão continua Python. Consulte [LANGUAGES.md](LANGUAGES.md) e [V7_INSTALLER_ACCEPTANCE.md](V7_INSTALLER_ACCEPTANCE.md).

### Portões de lançamento ainda abertos

- Aceitação real por plataforma anunciada, vinculada ao SHA candidato: instalação, preservação de dados sintéticos, recusa segura, remoção limpa e rollback; cofre e wrapper quando aplicáveis.
- Escopo final da localização e documentação explícita de telas não traduzidas.
- Avaliação do candidato Rust para CSV encerrada em COR-17 (Python mantido como padrão; Rust experimental). Este item não exige promoção do candidato antes da V7; ver atualização subsequente abaixo.
- Escolha explícita de licença pelo mantenedor e verificação dos termos de distribuição.
- Revisão final do candidato exato e autorização explícita para merge/tag/release.

Nenhum desses portões é fechado apenas pelo número de testes. A versão interna é 7.0.0; PR #8 permanece rascunho e a beta V7 não foi publicada.

### Subsequent automated baseline — 559978b

All four workflows passed at [559978b](https://github.com/corujareal/Raven-Eye/commit/559978b0aa1b526c1907f9073ae1e9c3fdb478cf): [regression](https://github.com/corujareal/Raven-Eye/actions/runs/48067485949) (6/6; Python 3.12 full offline suite: 1,063 passed, 3 skipped, 9 warnings), [native portability](https://github.com/corujareal/Raven-Eye/actions/runs/48067485932) (5/5), [dependencies](https://github.com/corujareal/Raven-Eye/actions/runs/48067485981) and [secret history](https://github.com/corujareal/Raven-Eye/actions/runs/48067485923). COR-17 candidate evaluation is complete: the Python CSV guard remains the production default, Rust CSV predicate experimental, per the serialization measurements documented in native/README.md. Actual platform acceptance, full localization, license and release authorization remain open. These results apply to the stated historical SHA, not subsequent edits.

Os critérios de recuperação local de SQLite e logs agora constam também no formulário de aceitação, em [V7_INSTALLER_ACCEPTANCE.md](V7_INSTALLER_ACCEPTANCE.md). Todos permanecem NOT RUN em plataformas reais. A revisão `1b6ac08` introduziu a retenção da configuração de log em falhas de substituição; sua auditoria de histórico de segredos foi aprovada, mas regressão, portabilidade e dependências ainda não estavam integralmente confirmadas nesta atualização. Não se deve atribuir os resultados do SHA anterior a essa revisão.


### Subsequent automated baseline — 32b23d6

[Exact tested revision](https://github.com/corujareal/Raven-Eye/commit/32b23d6f6eff9d29417003c427f64e6d3cbf6741) passed all four workflows:

- [Secret history audit](https://github.com/corujareal/Raven-Eye/actions/runs/48196474578): success.
- [Native portability smoke](https://github.com/corujareal/Raven-Eye/actions/runs/48196474342): success.
- [Security regression](https://github.com/corujareal/Raven-Eye/actions/runs/48196474404): success.
- [Dependency vulnerability audit](https://github.com/corujareal/Raven-Eye/actions/runs/48196474546): success.

Six regression jobs and five native smoke jobs passed. The [full offline Python 3.12 suite](https://github.com/corujareal/Raven-Eye/actions/runs/48196474404/job/147937495802) recorded 1,116 passed, 3 skipped and 9 warnings (38.56 s). Skips are not passes; the optional native extension was absent in that job. Reduced Doctor exception handling has seven new passing regression cases, including preserving full local debugging behavior and user interruption. Dependency output already emitted is outside its protection boundary.

The localized local file preservation integration cases also passed. COR-16 remains open for remaining localization and language review; COR-18 remains open for actual platform acceptance. The scoped defensive checklist is 2/6 verified, not an independent scan. License selection and explicit final approval remain outstanding. See [V7_INSTALLER_ACCEPTANCE.md](V7_INSTALLER_ACCEPTANCE.md). No release or merge is implied; this documentation-only update does not inherit CI approval from the tested SHA.

### Subsequent automated baseline — c7d889c

The exact tested revision [c7d889c](https://github.com/corujareal/Raven-Eye/commit/c7d889cd46a8b2af90deecb6cc6fff53b8513314) passed all four PR workflows: [regression](https://github.com/corujareal/Raven-Eye/actions/runs/48220093639), [native portability](https://github.com/corujareal/Raven-Eye/actions/runs/48220093873), [dependency audit](https://github.com/corujareal/Raven-Eye/actions/runs/48220093711) and [secret history audit](https://github.com/corujareal/Raven-Eye/actions/runs/48220093596). The [full offline Python 3.12 job](https://github.com/corujareal/Raven-Eye/actions/runs/48220085351/job/148017732590) recorded 1,145 passed, 3 skipped and 5 warnings in 35.15 seconds. No downloadable artifacts were returned by the portability run artifact listing. The five successful portability jobs do not establish native installation or vault acceptance. See [the acceptance record](V7_INSTALLER_ACCEPTANCE.md). The version, license decision and manual release gates remain unchanged. No release authorization; this documentation-only revision does not inherit approval from the tested SHA.


### Source ZIP privacy (COR-20)

The builder requires a Git checkout and packages the selected regular files from the exact committed HEAD, not working-tree or staged changes. It excludes known runtime paths and Git metadata, refuses selected committed symlinks or unsupported entries, validates the ZIP inventory and CRC, and replaces the previous output only after the new private temporary ZIP is complete. Choose an existing trusted output directory outside the checkout. This does not detect arbitrary secrets deliberately committed in allowed source paths, defend against hostile concurrent directory mutation, or certify distribution licensing. Seven synthetic Python 3.13 tests passed locally; full CI and actual candidate archive inspection remain separate gates. No distribution is published.

## Licensing decision (COR-19)

The maintainer has explicitly authorized GPL-3.0-only for the project's own materials and confirmed the necessary rights. The root LICENSE, Python and native Rust manifest metadata, README and NOTICE record this decision. Earlier statements about the absence of a license describe historical checkpoints. Third-party terms remain unchanged. Actual resolved dependency and bundled asset license review, attribution inventory and distribution artifact inspection remain separate pending checks. No independent license audit or release approval is implied by these metadata changes. The maintainer separately reported successful manual portability and installation testing; automated results remain revision-specific.
