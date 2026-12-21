[← Raven Eye](README.PT-BR.md)

# Raven Eye 6.6.6 · Documentação

## Instalação e diagnóstico

O projeto usa Python 3.11 a 3.14. Na raiz da cópia local, confira os destinos e as dependências com `sh installer/install.sh --dry-run`. O instalador de usuário é `sh installer/install.sh`. Ele pode solicitar autorização para instalar dependências do sistema e o comando global. A disponibilidade de um comando global não garante privilégios administrativos.

| Comando | Resultado |
| --- | --- |
| `raven` | Abre o menu principal |
| `raven --version` | Mostra a versão |
| `raven doctor` | Verifica o ambiente local |
| `raven doctor --json` | Mostra o diagnóstico em JSON |
| `raven database --integrity` | Confere a integridade do banco local |
| `raven report --version` | Lista os formatos disponíveis |

O campo `filesystem.database_path_ready` de `raven doctor --json` indica se o caminho configurado parece utilizável. O diagnóstico não cria pastas. Para conferir um banco existente, use `raven database --integrity`. A verificação abre o SQLite em modo de somente leitura e retorna `integrity=OK` em caso de sucesso. Se o arquivo estiver ausente, vazio ou ilegível, o comando retorna `integrity=FAILED` sem criar ou reinicializar o banco. A verificação do banco usa apenas a biblioteca padrão do Python com suporte a SQLite.

O menu inicial e o `doctor` mostram o UID efetivo da sessão quando o sistema fornece essa informação. No JSON, `environment.effective_uid` identifica a conta usada pelo processo. O campo `filesystem.settings_readable` indica se foi possível carregar as configurações ou usar os padrões na ausência do arquivo. Quando esse campo é verdadeiro, `filesystem.log_path_ready` estima se é possível gravar e rotacionar o log. O valor `null` indica que o log está desativado. Essas verificações não alteram permissões.

A prévia do instalador avisa quando o comando global existente será preservado. A prévia e a instalação conferem o marcador do lançador e o arquivo `raven.home`, se houver. Ambas preservam comandos não reconhecidos, arquivos com links e referências a outras instalações. A conta usada pelo instalador e o teste de versão não determinam qual conta executará uma sessão posterior.

Em Linux, quando `sha256sum` está disponível, a prévia identifica a cópia original do adaptador opcional `raven-system` de dezembro de 2026. Esse adaptador inicia toda a aplicação com a conta de origem, inclusive quando chamado com `sudo`. Se faltar o lançador pessoal, a execução termina antes de abrir o Python. O aviso identifica o arquivo encontrado no destino global. Ele não comprova qual arquivo o sistema selecionou em outra sessão.

O instalador e os avisos do inicializador usam inglês por padrão. Defina `RAVENEYE_LANG` como `pt`, `en`, `es` ou `ru` para escolher o idioma de instalação, atualização e recuperação. As ferramentas externas e o sistema operacional usam suas próprias preferências de idioma. Para ver a prévia em português, use `RAVENEYE_LANG=pt sh installer/install.sh --dry-run`.

Use caminhos absolutos, sem links simbólicos, barras duplicadas nem barra final. O instalador preserva as pastas de trabalho Git e recusa um arquivo `raven.home` sem o comando correspondente. Se houver uma recusa, confira os destinos antes de tentar novamente.

Se uma atualização falhar ou receber `TERM` antes de concluir, o instalador tenta restaurar os arquivos anteriores, inclusive o inventário usado na remoção. Se a restauração falhar, guarde a cópia de segurança indicada na mensagem. Um desligamento abrupto ou `SIGKILL` impede essa recuperação automática.

## Idioma e preferências

Abra **2 → 33**. Escolha **1** para inglês, **2** para português, **3** para espanhol ou **4** para russo. **00** cancela. Use **32** para gravar a configuração. A saída normal também tenta salvar e informa o resultado. Na mesma sessão, a ajuda, a versão, os diagnósticos, o leitor de logs e os PDFs já usam o idioma escolhido. Um novo processo usa a preferência salva. O `doctor` verifica os caminhos gravados em disco, mesmo quando a sessão mostra o resultado em outro idioma. Os nomes dos comandos e as chaves dos arquivos estruturados permanecem estáveis.

Se outra sessão alterar ou apagar o arquivo de configuração, o Raven Eye cancela a gravação. As alterações pendentes valem só até você sair. Reinicie o programa para carregar a configuração atual e refaça as alterações que deseja manter. Se outra sessão estiver salvando, espere a conclusão antes de tentar novamente.

O Raven Eye preserva o arquivo de configuração marcado como somente leitura. O campo `filesystem.settings_path_ready` de `raven doctor --json` estima se as permissões do arquivo e do diretório permitem salvar. A verificação mantém ambos intactos. Se o novo arquivo privado ficar sem permissão de leitura ou escrita para o dono, a gravação falha e a configuração anterior permanece. O ZIP do código-fonte e o instalador excluem os arquivos temporários de configuração.

Em **2 → 31**, o terminal oculta as chaves de API durante a digitação. Se a entrada oculta estiver indisponível, a chave atual é preservada. Pressionar Enter com o campo vazio limpa a preferência. Use **9** para salvar. As variáveis de ambiente continuam tendo prioridade.

## Relatórios e logs

Em **1 → 6**, use `export` para escolher um arquivo, o formato e o destino. Para converter um JSON do Raven Eye em HTML, use `raven report resultado.json -f html -o resumo.html`. Escolha um arquivo de saída novo. A conversão não faz requisições de rede. O leitor reconhece `grep`, `head`, `tail`, `watch` e `delete`. A confirmação literal `SIM` move o arquivo para `.raveneye_trash/`.

Para visualizar, converter ou exportar um relatório ou log, escolha um arquivo regular da sua conta, sem links simbólicos ou links físicos adicionais. Se a origem mudar durante a leitura, a operação será cancelada. Tente novamente com uma cópia estável. Logs de texto podem conter registros JSON. O leitor oculta campos JSON incompletos e mascara valores sensíveis nos registros reconhecidos.

Use `watch` para acompanhar um log em uso. Se o arquivo não existir ao iniciar, o leitor avisa e encerra. Durante a rotação, ele aguarda o novo arquivo. Em logs de texto, o leitor oculta linhas com UTF-8 inválido. A exportação informa a primeira linha afetada e cancela a gravação.

A lixeira deve pertencer à sua conta e ser acessível apenas por você. O programa recusa arquivos com vários links físicos e caminhos com links simbólicos. Ao mover um arquivo entre sistemas de arquivos, ele primeiro verifica se a cópia terminou e se o original permaneceu inalterado.

Escolha um nome novo ao exportar logs em CSV, JSONL ou PDF. O Raven Eye preserva arquivos existentes e cria a saída com acesso restrito ao usuário. O PDF gerado pelo menu usa o idioma da sessão, mesmo antes de salvar as preferências. Ao copiar um PDF existente, o conteúdo permanece igual.

Os títulos de TXT, HTML, Markdown e PDF seguem o idioma da sessão ou a preferência salva. As colunas do CSV e as chaves do JSON permanecem estáveis. Para russo, é necessária uma fonte local com caracteres cirílicos, como DejaVu Sans ou Noto Sans, nas versões normal e negrito. A geração do PDF funciona offline.

## Dados locais

A instalação guarda `raven_eye_config.json` em `~/.config/raveneye/`, o banco `raveneye.db` e `reports/` em `~/.local/share/raveneye/` e o log em `~/.local/state/raveneye/`. Caminhos absolutos em `XDG_CONFIG_HOME`, `XDG_DATA_HOME` e `XDG_STATE_HOME` substituem as bases correspondentes. A execução pelo código-fonte usa a pasta de trabalho. O arquivo de configuração usa Base64 para chaves salvas, sem criptografia. Prefira [variáveis de ambiente](docs/api-integrations.md).

Quando uma pasta depende de `HOME`, o aplicativo exige um caminho absoluto. Se a variável estiver ausente, ele consulta a pasta pessoal da conta. Se estiver vazia ou contiver um caminho relativo, o aplicativo recusa os caminhos que dependem dela. O campo `filesystem.invalid_home` em `raven doctor --json` indica esse problema.

Use caminhos distintos para as configurações, o banco e o log. Reserve também os sufixos `-wal`, `-shm` e `-journal` do SQLite e as cópias `.1`, `.2` e `.3` do log. Se `filesystem.storage_paths_conflict` for `true`, corrija os caminhos antes de gravar. O valor `null` indica que a comparação não foi concluída.

Reserve `.env` para as variáveis de ambiente. Em `raven doctor --json`, `filesystem.log_files_private` vale `false` se o log ou algum backup permite acesso ao grupo ou a outros usuários. O valor `null` indica que o log está desativado, que não há arquivos ou que a verificação falhou. O diagnóstico não altera permissões. Ao abrir o log, o aplicativo restringe o acesso aos arquivos da conta sem conceder permissões ao proprietário.

A rotação usa links físicos no mesmo diretório. Se o log for substituído ou um backup mudar durante a sessão, o aplicativo avisa e interrompe a gravação ou a rotação afetada. Confira os arquivos antes de reiniciar. Se uma segunda falha impedir a recuperação, preserve qualquer arquivo `.raveneye-rotation-*.log` para recuperar o histórico.

Se você já tem dados na pasta de trabalho, use `RAVENEYE_PORTABLE=1` nessa pasta para continuar com os caminhos anteriores. A atualização não move arquivos automaticamente.

Em `raven doctor --json`, `filesystem.database_files_private` vale `false` se o banco ou algum arquivo auxiliar permitir acesso ao grupo ou a outros usuários. O valor é `null` quando não há arquivos ou não foi possível verificar as permissões. O diagnóstico e a verificação de integridade preservam as permissões. Antes de abrir um banco antigo para gravação, o RavenEye verifica uma cópia privada e restringe o acesso aos arquivos expostos ao proprietário (`0600`). A operação mantém o proprietário e não concede permissões adicionais.

A verificação do SQLite usa uma cópia temporária privada do banco e do WAL. Reserve espaço para os dois arquivos. Se o banco mudar durante a cópia ou precisar de recuperação, a verificação pode falhar. A desinstalação preserva arquivos extras ou modificados. Sem inventário, a pasta é mantida.

Para conferir o que a desinstalação removeria, use `sh installer/uninstall.sh --dry-run`. Para remover a instalação do usuário, use `sh installer/uninstall.sh`.

A prévia confere o inventário quando ele existe. A remoção é cancelada se o inventário for inválido, algum arquivo de controle tiver vínculos adicionais ou o `raven.home` existente não contiver uma única linha com a pasta da instalação. Confira os caminhos e faça uma cópia de segurança dos dados antes de tentar novamente.

O desinstalador lê o idioma salvo quando o Python 3 está disponível. Para escolher outro idioma, use `RAVENEYE_LANG=pt sh installer/uninstall.sh --dry-run` com `pt`, `en`, `es` ou `ru`. Ele preserva cópias Git e pastas sem um marcador de instalação válido.

[Eventos JSONL](docs/scan-event-log-v1.md#português) · [Estrutura e atualização](MIGRATION.md#português)
