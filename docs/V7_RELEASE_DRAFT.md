# Raven Eye V7 — notas da beta pública (rascunho)

**SEE BEYOND THE SURFACE.**

Estado: **não publicada**. Texto preparado para uma futura apresentação; nenhum número de beta definitivo, tag, pacote ou release foi criado. A linha de desenvolvimento V7 ainda utiliza a versão interna 6.6.6. Referência funcional validada: [`7b2bb107d73ad1c6e95c23fb623bf83903bbb648`](https://github.com/corujareal/Raven-Eye/commit/7b2bb107d73ad1c6e95c23fb623bf83903bbb648), [PR #7](https://github.com/corujareal/Raven-Eye/pull/7).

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
2. Use um checkout novo ou destino separado. Inspecione `sh installer/install.sh --dry-run` antes de instalar. Não execute como root por padrão. O instalador pode solicitar privilégios para componentes de sistema/wrapper; a aceitação real desse caminho permanece pendente.
3. Se a versão antiga não for reconhecida, não force a instalação nem a desinstalação. Preserve o diretório anterior em um local privado separado (sem sobrescrever outro backup) e use um destino limpo; o mantenedor relatou sucesso após essa intervenção. Não é migração automática nem prova de preservação integral.
4. Revise as configurações antigas manualmente em editor local confiável; não copie chaves Base64, senhas embutidas em URLs ou tokens para o novo JSON. Use variáveis de ambiente ou o cofre quando disponível. Sem cofre, as chaves inseridas no menu ficam na sessão. Arquivos antigos inseguros podem bloquear o salvamento; não são alterados automaticamente. Rotacione credenciais previamente expostas quando necessário.
5. Confira somente o diagnóstico local e a identificação da versão. Para voltar à versão anterior, preserve primeiro os dados novos, mantenha os conjuntos de dados separados e restaure manualmente o backup consistente; não há garantia de downgrade automático de esquema.

Referências: [LOCAL_DATA.md](LOCAL_DATA.md), [V7_INSTALLER_ACCEPTANCE.md](V7_INSTALLER_ACCEPTANCE.md). Não compartilhe backups ou logs brutos.

## Evidências já realizadas

Todos os links abaixo são de execuções existentes, não de uma nova rodada. O SHA funcional é `7b2bb10`; as alterações de apresentação posteriores são documentais.

| Verificação | Evidência e alcance |
| --- | --- |
| Linux Ubuntu, CPython 3.11–3.13 | [6/6 jobs](https://github.com/corujareal/Raven-Eye/actions/runs/47921564397); 684 aprovados, zero falhas, 3 skips antes de instalar Rust por versão |
| Regressão selecionada e nativa | 450 aprovados/3 skips e 31 aprovados com Rust por versão no mesmo CI; [segunda execução](https://github.com/corujareal/Raven-Eye/actions/runs/47921579310) aprovada |
| Dependências Python | [Auditoria aprovada](https://github.com/corujareal/Raven-Eye/actions/runs/47921579235/job/146985721895) no SHA indicado |
| RustSec | [cargo-audit 0.22.2 aprovado](https://github.com/corujareal/Raven-Eye/actions/runs/47921579235/job/146985721320) em 07/12/2026 UTC, 1.627 avisos consultados e 15 entradas examinadas; nenhum alerta bloqueante no lock auditado |
| Histórico de segredos | [Auditoria aprovada](https://github.com/corujareal/Raven-Eye/actions/runs/47921579343) no SHA indicado |
| Cofre e instalador | [Fixtures de credenciais](https://github.com/corujareal/Raven-Eye/actions/runs/47908918577) e [fixtures de instalação/rollback](https://github.com/corujareal/Raven-Eye/actions/runs/47918502295); não certificam os serviços reais |
| EndeavourOS, Python 3.14.10 | Relato local: dependências, Doctor, menus e inicialização funcionando; instalação informada como bem-sucedida após separar a anterior. Persistência aparente da chave entre execuções, mas backend, isolamento e ausência de segredo em saídas não comprovados. Não equivale à matriz integral do CI. |

O hash do Cargo.lock aprovado é `edacb10eef482b537af18d424b2e4e26b8d75f2be499eb6ccde39b591e8cfdbd`. As auditorias são pontuais: não garantem ausência de vulnerabilidades futuras. O aviso de dependência retirada do registro do próprio auditor (`pin-project-lite 0.2.17`) não pertence ao lock da extensão. Versões travadas não demonstram reprodução byte a byte. As contagens entre suítes contêm repetições; não representam cobertura percentual.

## Limitações conhecidas e pendências existentes

- KWallet/Secret Service real: backend, recuperação/remoção verificadas em perfil descartável, ausência em JSON/logs e fallback sem serviço ainda pendentes.
- Linux: preservação de dados, instalação/desinstalação e wrapper com privilégios reais ainda não validados integralmente. Um destino antigo não reconhecido pode bloquear tanto instalação quanto desinstalação. Rollback não cobre transações de gerenciadores de pacotes.
- Termux Android nativo: não validado. Caminho estático previsto, sem browser headless; não declarar suporte completo. Windows/macOS e ACLs não validados.
- Redação heurística não identifica segredos arbitrários, campos desconhecidos ou conteúdo sensível em caminhos de URL. Backups e logs históricos podem conter dados brutos; PDFs copiados não são sanitizados. Guardas POSIX não eliminam corridas hostis de filesystem nem fornecem criptografia.
- Diagnósticos locais anteriores registraram linhas de progresso sobrepostas, classificação imprecisa de falhas de DNS e indicação de conclusão sem coleta bem-sucedida. Não houve correção ou validação nova nesta rodada.
- Permanecem referências do scanner aposentado, revisão residual documentada e metadados/artefatos da versão 6.6.6. Não declarar versão final nem produção certificada.
- Licença não declarada; seleção explícita pelo mantenedor antes de apresentar o projeto como open source. Canal privado de segurança: ver [SECURITY.md](../SECURITY.md); disponibilidade do formulário privado não foi confirmada.

## Relatos

[Issues](https://github.com/corujareal/Raven-Eye/issues) para bugs comuns; [SECURITY.md](../SECURITY.md) para possíveis vulnerabilidades. Inclua versão/SHA, ambiente e evidências mínimas sanitizadas. Não publique dados sensíveis.

Rascunho documental apenas. Não é lançamento, convite a testadores, autorização para merge ou tag.

### Installer usability correction

A maintainer-reported normal run on EndeavourOS produced uninventoried Python caches and blocked uninstall. The installer/launcher now suppress implicit bytecode generation and accept only conventional cache artifacts associated with inventoried source files; unknown data remains blocked. The source packaging step excludes local runtime directories under installer/, reports inaccessible source paths clearly, and refuses invocation through sudo. No change to network functionality; a DNS failure still requires recovery of the local network. The preceding CI links remain historical until the new functional commit is validated.
