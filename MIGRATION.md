# Atualização da 6.6.6

Os números de 1 a 8 no salão principal continuam os mesmos. Os índices
retirados das configurações ficam livres para preservar os outros atalhos.
Use 2 → 33 para escolher o idioma e 32 para salvar.

O menu de mapeamento perdeu as opções 8 e 9. A opção 8 do salão principal
continua disponível para consultas personalizadas. As 88 consultas embutidas
foram removidas. Arquivos de consulta do usuário permanecem intactos.

A conversão de arquivos antigos ignora as pontuações das respostas de busca.
O JSON preserva o horário original em `meta.timestamp` e registra a duração
em `summary.duration_seconds`. O leitor aceita o formato anterior.

O arquivo `raven_eye_config.json` continua no diretório de trabalho.
Os dados de uma instalação anterior e os relatórios históricos ficam intactos.
Um banco novo contém apenas a tabela de metadados locais.

Os relatórios JSON usam `meta`, `summary` e `data`. O CSV agora se chama
`<base>_report.csv` e contém as colunas `categoria`, `alvo` e `detalhe`.
Os [eventos JSONL](docs/scan-event-log-v1.md) conservam as chaves em inglês.

O lançador continua em `RavenEye.py`. Os módulos de interface e configuração
ficam em `raveneye_pkg/`, o leitor em `raveneye/cli/` e a função de ocultação
de dados de URL em `raveneye/core/urls.py`. O caminho antigo dessa função
continua disponível para os módulos existentes.
