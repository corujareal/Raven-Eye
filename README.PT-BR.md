<div align="center">

<img src="assets/nightwatch-raven.svg" width="880" alt="RAVEN EYE // V7.0.0">

# RAVEN EYE // V7.0.0

Auditoria web autorizada e organização de evidências

![version](assets/hud-tech-version.svg) ![python](assets/hud-tech-python.svg) ![linux](assets/hud-tech-linux.svg) [![GPL-3.0-only](assets/readme-lang/license.svg)](LICENSE)

[![English](assets/readme-lang/switch-en.svg)](README.EN.md)

**[Release oficial v7.0.0](https://github.com/corujareal/Raven-Eye/releases/tag/v7.0.0)** · **[Documentação](DOCUMENTATION.PT-BR.md)**

</div>

## Visão geral

Ferramenta modular de terminal para pesquisa web autorizada, crawling, relatórios locais e diagnóstico do ambiente. A versão 7.0.0 está publicada em código-fonte, com extensão nativa Rust opcional e fallback Python. Não inclui binários nativos pré-compilados. O scanner dedicado foi descontinuado.

[Banner original do projeto](assets/banner.svg) · [Vídeos do mantenedor](https://www.youtube.com/@corujareal.01/videos)

## Compatibilidade do comando no Linux

A instalação normal disponibiliza `raven` em `~/.local/bin`. Em sistemas nos quais o sudo usa um PATH separado, um administrador pode instalar o [adaptador de comando global](installer/raven-system) opcional após revisá-lo. No Linux com util-linux, caso `/usr/local/bin/raven` ainda não exista, execute a partir de um checkout confiável:

```sh
sudo test ! -e /usr/local/bin/raven &&
sudo test ! -L /usr/local/bin/raven &&
sudo install -o root -g root -m 0755 installer/raven-system /usr/local/bin/raven
```

O adaptador localiza a instalação pessoal padrão e **descarta os privilégios antes de executá-la**, mesmo quando chamado com `sudo raven`. Não é um modo de execução como root. A instalação e remoção do adaptador são separadas do instalador pessoal; o comando acima não substitui um launcher global existente.

## Documentação

Aceitação de plataformas, instalador, integrações opcionais, proteção de dados locais e evidências de validação.

[Abrir guia técnico completo](DOCUMENTATION.PT-BR.md)

<div align="center">

[Apoiar desenvolvimento](https://livepix.gg/corujareal)

<img src="assets/footer.svg" width="880" alt="Coruja">

</div>
