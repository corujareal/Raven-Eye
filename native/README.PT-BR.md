<div align="center">

## Select your language // Selecione seu idioma

[![English](../assets/readme-lang/en.svg)](README.EN.md) [![Português](../assets/readme-lang/pt.svg)](README.PT-BR.md)

<img src="../assets/nightwatch-raven.svg" width="880" alt="Raven Eye">

[![GPL-3.0-only](../assets/readme-lang/license.svg)](LICENSE)

[Project / Projeto](../README.md)

</div>

![Edição em português](../assets/readme-lang/entry-pt.svg)

# Backend Rust opcional (fundação V7)

Extensão PyO3 experimental e exclusivamente local para sanitização de texto de terminal e classificação de risco de fórmulas CSV. A implementação Python permanece como fallback padrão. A extensão nativa não implementa operações de rede, scanner ou crawler.

Em ambiente virtual de desenvolvimento isolado, com Rust e Maturin instalados, execute a partir da raiz do repositório:

    maturin develop --manifest-path native/Cargo.toml --locked
    python -m pytest tests/core/test_v7_local_data.py

Cargo não passa a ser requisito do instalador nem do usuário final. O crate independente tem seu próprio native/Cargo.lock versionado, sem workspace pai. Para construir wheels explicitamente com o lockfile:

    cargo fetch --locked --manifest-path native/Cargo.toml
    maturin build --manifest-path native/Cargo.toml --locked --offline --release
    cargo audit --file native/Cargo.lock --deny warnings

O CI fixa Maturin 1.16.0, obtém os crates travados antes da compilação offline em diretórios novos de cache e target, verifica que o lockfile não mudou e audita o lockfile inteiro com cargo-audit 0.22.2, sem ignorar avisos. O wheel Poetry permanece exclusivamente Python. Atualizar dependências é manutenção explícita: revise o diff e repita auditoria, build e testes de paridade. Versões travadas não garantem binários idênticos byte a byte. A validação de plataformas, incluindo Termux, é separada; consulte o escopo atual do projeto.

## Benchmark local repetível

Após instalar um wheel em modo release, execute da raiz:

    python -m scripts.benchmark_terminal

Compara a referência Python e o wrapper híbrido em oito cargas sintéticas: ASCII curto original e Unicode misto (4 Ki e 256 Ki caracteres), ASCII limpo (4 Ki e 256 Ki), ASCII com controles (4 Ki), Unicode limpo (4 Ki) e controles densos (4 Ki). Verifica igualdade primeiro, alterna a ordem e registra cinco amostras brutas, medianas, aceleração e metadados do ambiente em JSON. O GitHub Actions guarda o resultado após o build nativo. Os tempos são informativos, não critérios fixos de aprovação; runners compartilhados variam. Não se pode inferir desempenho do programa inteiro, crawler ou rede.

## Despacho adaptativo

O wrapper encaminha strings Python exatas compostas apenas de ASCII, com pelo menos 4096 caracteres, à referência Python mesmo com o wheel nativo instalado. Entradas menores e Unicode priorizam Rust, preservando o fallback para surrogates. O limiar é provisório: no CI Linux do commit 35929df a referência Python foi mais rápida para ASCII limpo de 4 Ki e 256 Ki e ASCII com controles de 4 Ki, em Python 3.11–3.13. Não é um ponto de cruzamento universal de hardware ou interpretadores. As duas rotas usam a mesma política; testes diretos ainda exercitam Rust.

## Verificação portátil de dados locais

Na raiz, em ambiente Python isolado sem wheel nativo:

    python -m scripts.check_native_backend python

Após instalar o wheel opcional:

    python -m scripts.check_native_backend rust

Ambos validam parsing JSON estrito, publicação atômica e rollback, limpeza de temporários, permissões POSIX e rejeição de links quando aplicável. O modo nativo verifica o despacho real em torno de 4096 caracteres e fallback para surrogates Unicode. Fixtures locais e temporárias não usam credenciais, alvos ou pacotes Python de terceiros. Não é aceitação integral da instalação.

O CI do commit c21a9f8 passou em Ubuntu/Python 3.14 e macOS/Python 3.13 e 3.14 (run 47964879381), incluindo política CSV e paridade de escalares Unicode ampliadas. O modo Python foi exercitado em Debian 13 x86-64 CPython 3.13.5, inclusive modo otimizado, em cópia isolada dos módulos relevantes; não houve instalação integral nem build nativo ali. Arch, Termux e outras distribuições exigem validação nativa própria. Registre SO, arquitetura, Python, commit e resultado.

## Predicado CSV experimental

O wheel opcional oferece `spreadsheet_formula_risk(text)`, compatível com a política Python, incluindo os espaços U+001C–U+001F específicos de Python. Exportadores em produção continuam usando a proteção Python compartilhada; o predicado Rust não é despachado automaticamente. A verificação portátil compara todos os prefixos escalares Unicode e fixtures literais. O benchmark de terminal registra cinco cargas candidatas adicionais separadamente. Não há alegação de aceleração ou alteração de despacho antes de evidências de paridade e tempo. Rust aceita UTF-8; surrogates exclusivos do Python permanecem na proteção Python. Testes locais sintéticos não garantem interpretação idêntica em todos os aplicativos de planilha.

### Baseline do predicado e benchmark de serialização

O CI Linux no commit c21a9f8 (run 47964879326) registrou razões tempo Python / tempo Rust. Valores acima de 1 favorecem Rust.

| Carga | Python 3.11 | Python 3.12 | Python 3.13 |
| --- | ---: | ---: | ---: |
| Texto curto | 2.566 | 2.923 | 1.557 |
| Fórmula curta | 2.399 | 2.733 | 1.444 |
| Prefixo Unicode | 1.507 | 1.115 | 2.379 |
| Prefixo ASCII | 0.524 | 0.650 | 0.673 |
| Texto longo | 2.394 | 2.705 | 1.478 |

São medições diretas do predicado, não aceleração da exportação CSV. Mantenha a proteção Python até que medições justifiquem mudança. O benchmark também mede serialização CSV em memória com a proteção Python e um adaptador Rust candidato, incluindo checagem de tipos e fallback Unicode. Verifica resultados idênticos, alterna ordem e grava cinco amostras por três cargas sintéticas. Não inclui I/O, parsing de relatórios ou redação de segredos. Sem credenciais ou alvos de rede; tempos informativos, não gates de release.

### Resultado de serialização e decisão de produção

No commit 3493cc8, o [CI de regressão de segurança](https://github.com/corujareal/Raven-Eye/actions/runs/47965500729) registrou razões tempo proteção Python / adaptador Rust:

| Carga | Python 3.11 | Python 3.12 | Python 3.13 |
| --- | ---: | ---: | ---: |
| Células curtas | 1.176 | 1.231 | 0.996 |
| Células mistas | 1.301 | 1.395 | 1.022 |
| Prefixos longos | 1.026 | 1.062 | 1.043 |

O candidato passou na paridade, mas não demonstrou melhora consistente e convincente na serialização. A proteção CSV Python permanece inalterada; Rust é experimental. Não trate tempos sintéticos como exportação completa nem use-os para justificar Rust obrigatório. Reavalie com cargas representativas, tempo real de exportação e equivalência nativo/fallback em plataformas-alvo. Nenhuma nova dependência ou requisito de deploy.

Os dois modos portáteis renderizam o catálogo EN/PT/ES/RU, comparam multiplicidade e formatação de placeholders e rejeitam controles cobertos pela sanitização existente. O workflow roda também quando o catálogo ou inicialização do pacote muda. Não é validação integral de localização CLI ou instalação.

### Matriz de arquiteturas ampliada

O workflow de portabilidade agenda Ubuntu 24.04 ARM64 e macOS 15 Intel com Python 3.13. Os jobs mantêm actions fixadas, builds offline com lockfile após fetch e verificações de paridade Python/nativo. Registre resultados apenas após sucesso do CI. Linux ARM64 não equivale a Android/Termux; SO, biblioteca C, empacotamento e runtime diferem. Smoke nativo no macOS Intel não certifica o instalador ou aplicativo integral.

[Referência de runners hospedados pelo GitHub](https://docs.github.com/en/actions/reference/runners/github-hosted-runners).

### Empacotamento Python e nativo opcional separado

O pyproject.toml da raiz seleciona poetry.core.masonry.api para Python; native/Cargo.toml descreve a extensão separada raveneye_native. Maturin 1.16.0 constrói explicitamente a extensão opcional com o manifesto descrito. O aviso de que o backend da raiz não é maturin refere-se ao empacotamento Python comum e não indica sozinho falha do build explícito. Não mude o backend apenas para silenciá-lo.

No [commit 919051e](https://github.com/corujareal/Raven-Eye/commit/919051e5f4ae0b2e30eea6d6f5d45fd6adade255), o [job macOS ARM64 / CPython 3.14](https://github.com/corujareal/Raven-Eye/actions/runs/48203723760/job/147962242797) mostrou o aviso, construiu raveneye_native-0.1.0-cp314-cp314-macosx_11_0_arm64.whl e passou nos modos Python e Rust. Os cinco jobs de portabilidade passaram. Evidência de build explícito de desenvolvimento, não de wheel público publicado, build Rust na instalação Python comum ou aprovação de todos os instaladores. Sem alterações de pacote Python, manifesto nativo ou requisitos de deploy.

[Guia Maturin 1.16.0](https://github.com/pyo3/maturin/blob/v1.16.0/guide/src/distribution.md).

### Metadados legais do wheel nativo

O projeto nativo possui pyproject.toml próprio, com Maturin e versão de Cargo.toml. A raiz usa Poetry. LICENSE e NOTICE nativos são cópias exatas dos arquivos da raiz; atualize juntos. O workflow de inspeção verifica as cópias embutidas, nome, versão e expressão de licença. Não certifica atribuição de terceiros, redistribuição binária ou obrigações de código correspondente.

[PEP 639](https://peps.python.org/pep-0639/).

O [inventário de licenças de terceiros](THIRD_PARTY_LICENSES/NOTICE.md) mapeia crates travados aos textos preservados. O CI compara inventário e hashes com fontes Cargo resolvidas e verifica inclusão no wheel. Atualize o inventário e os textos junto com o lockfile. Não é revisão completa de conformidade de redistribuição.
