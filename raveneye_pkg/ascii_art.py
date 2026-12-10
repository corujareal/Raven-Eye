from __future__ import annotations

"""Todas as artes ASCII exibidas nos menus."""


import shutil

from raveneye_pkg.terminal import Fore, Style, _print_art
from raveneye_pkg import state
from raveneye_pkg.i18n import translate
from raveneye_pkg.constants import TOOL_VERSION


# ==================================================================
# ASCII ARTS
# ==================================================================
def ascii_raven_eye_logo() -> None:
    """Logo principal RavenEye — olho vermelho."""
    tagline = "          See Beyond the Surface v" + TOOL_VERSION
    if _print_art(Fore.RED, r"""
                      :
                     :-:
                    :::::
                    :::::-
                   %%@@@@%@@@@@@%
                @@@@%@@@@@%@@@@@@@@@@
             @@@@@@@@@@%  :--.@@@@@@@@@@@#
          %@@@@@@@%::      :--.   @@@@@@@@@@@@@
       :@@@@@     :-:  .--  :--:      @@@@@@@@@
     %@@@@@      .::  --+@%- .---         %@-
      @@         :--: .-+%--  :---   @@@@
                  ----  ---  :-:. @@@@@@
          @@@@@@@  :--:      :-:@@@@@@@
            .@@@@@@@ ---:    +%%@@@@@
                 .@@@@@--    +%%@@@
                        --- :::
                         ---:::
    """, "RAVENEYE\nv" + TOOL_VERSION, min_width=len(tagline)):
        print(Fore.WHITE + tagline + Style.RESET_ALL)
    print()


def ascii_spider_web() -> None:
    """Marca tribal para Web Crawler Mapeamento."""
    _print_art(Fore.LIGHTWHITE_EX, r"""
                            @
                           @@
                           @@@
                      @@@%@@@@@
                      =    @@@@@@@
                      @@@@@@@@ @@@   @   @@@@
                     @@@@@@@@@@@@@@@@@@@@@@@@@@%@
                       @@@@@@ @@@@    @@ @@@@
                       %  @@@@@@@@@@@@@+
                       @@@@@@@@@#     @@
                           @@@ @@@@@  @*
                     ...   @@@@%@@@ .@@*
                 %@@@@@@@@@@@@@@@@@@
                 @@@@@%@@ @@@@    @@@
                 @@@    @  @#  @@@  @@@
                  @@-@@@-%@@# @@@@-@@@
        @@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@ @
     *@@@@@@@-:@@@@::  @@@@@@@@      @@
          =@      @@@@@@@@@@@@@     @
                  @@@ @@@ @@#@@@
                  @@ @@%  @@= @@@
                      @@   @# @@@
                       @@@@@@@@@
    """, "WEB CRAWLER MAPEAMENTO")


def ascii_skull() -> None:
    """Caveira deformada para Web Crawler Ofensivo."""
    _print_art(Fore.YELLOW, r"""
                            *
                            **       .:
                            +*: * =* *+
                          * +** * -*  *
                          :*  * * -*  + *
                          ********-****=*
                          *+******-******.
                         ****++**++********
                        =*********+********
                        ******+*+*#*** *****
                        ***    ******    ****
                         ***  *******   *****
                        **###***************
                        # ######**#########
                        # ####*######*####*#
                           #*#*###%#####%# #
                           #####%%%=%%%:% %@
                           #.%%%%%% % % . @
                              %%% % %%@*% @
                              #%%%%%%  *%
                              % %%:+%
                                 @   @
    """, "WEB CRAWLER OFENSIVO")


def ascii_bruteforce() -> None:
    """Centopeia para Bruteforce."""
    _print_art(Fore.WHITE, r"""
                 =*     *  *
              **@@@@ ***@@@@******
             *#@@@*#*@@@@@*@@@@@@@**   =                  **@*
         **@@@#@@@@@@@@@@@@@@@@@@@@@@@@*              **@@@@@#
       * **@@*@@@@@@@@@@@@@@@@@@@@@@@@@@@::        *@@@@@@@@@
     **@**#@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@**-    **@@@@@@@@**
     **@@**@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@*@@@@@@@@@@@***
    **@@@@@@@@@@@@@@@##@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@%*
    **@@@@@@@@@@@@@*    #*@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@**
    @@@@@@@@@@@@@@**    *#@@*@@*#@@@@@@@@@@@@@@@@@#@@**
    @@@@@@@@@@@           *@@@@**@@@@@@@@@@@@@@#@@@@#
    ***#@@#@@#              **  **@@*@@**@@@@@@@@**
        *@@@**                   **@@*@@:**@@****#
                                    * **   **
    """, "FORCA BRUTA")


def ascii_eye_double_pupil() -> None:
    """Olho de duas pupilas para o modulo Nmap."""
    _print_art(Fore.CYAN, r"""
                       .  ..
                  ................
               ..........::..........
             ......:-+###%%%##+-:.....
             ....:=#%%%%%%%%%%%%#+:....
            ...::*#%#***%%%##*+#%%#-.....
            ...:+#*=-+-++::+++=+=*%#:....
            ...:**:==. -.:.....-+-%%-:...
            ...:**:=-   ..:.. .-+-%%:....
            ....-*+-====+:.-+-===#%=:...
            .....-**+====*##***###=.....
             .....:=+*#########*=:.....
              .......:-==++=--:.......
                  ...............
                      ........
    """, "NMAP")


def ascii_radiation() -> None:
    """Caveira de bode para NUKE."""
    _print_art(Fore.RED, r"""
                    @%@@@@@@@@
                ---*%@@*@%@%@@@@@@      ---##***
               -- ---***#* #*@@@@@@@% -----**#*@@*
              ----:      *###:@@@@@@@@-----***#@@@
              ---***#**--:---:+-*****@*-++****@@@%
             :-- *-       :-----**+@*#@@%****@@@%
             ---*#*          ---*-*@@  @% %@@@*%
             :-*+#**          :****@@  @@  @@-
     --****#*****#*#          -****#@@  @  @@-      **@@%
    --***--*******-**        --- ****#  @  @@----**@@%@#*
    ---***+#******--*        ---*#*#@@ @:@%@*----****#**
     :-*     ***+             --****@@@@@@%*----:* ---
                              ---#***@@ @ %
                              --- -**%@@@@+
                               -- -**@@@@@
                                ---- @@@**
                                  .-***+**  -:  -  -  --  -  -
                                   -#****
                                   --***
    """, "NUKE")


def ascii_book() -> None:
    """Livro para Leitura de Logs."""
    _print_art(Fore.CYAN, r"""
       ___________
      /           \
     /   _______   \
    |   |       |   |
    |   |  LOG  |   |
    |   |       |   |
    |   |_______|   |
    |               |
    |_______________|
    |_______________|
    """, translate(state.config.get("language"), "LOG READER"))


def ascii_books_stack() -> None:
    """Pilha de livros para Google Hacking."""
    _print_art(Fore.CYAN, r"""
                          @@ @@@@@
                  @@        @@       @@
                 @@        @@        @@@@@@
                @@@@@@@@@@@@@@@@@@@@ @ @@ @
               @@@@@@@@@@@@@@@@@@@ @@@@@@ @
                    @@@@@@@@@@@@@@@@@@@@@@@
                     @@@@@@@@@@@@@@@@@@@@@@
                      @@@@ @@@@@@@@ @@@@@@@
                        @@@@@@@@@@@@@
                         @@@@@ @@
    """, "GOOGLE HACKING")


def ascii_main_hall() -> None:
    """Salão Principal: banner de alta visibilidade e leitura rápida."""
    width = max(1, shutil.get_terminal_size(fallback=(80, 24)).columns)
    if width < 72:
        print()
        for color, label in ((Fore.MAGENTA, "RAVENEYE"),
                             (Fore.WHITE, f"v{TOOL_VERSION}"),
                             (Fore.MAGENTA, translate(state.config.get("language"), "MAIN HALL"))):
            for offset in range(0, len(label), width):
                print(color + label[offset:offset + width] + Style.RESET_ALL)
        print()
        return
    art = r"""
╔══════════════════════════════════════════════════════════════════════╗
║                                                                      ║
║              ██████╗  █████╗ ██╗   ██╗███████╗███╗   ██╗            ║
║              ██╔══██╗██╔══██╗██║   ██║██╔════╝████╗  ██║            ║
║              ██████╔╝███████║██║   ██║█████╗  ██╔██╗ ██║            ║
║              ██╔══██╗██╔══██║╚██╗ ██╔╝██╔══╝  ██║╚██╗██║            ║
║              ██║  ██║██║  ██║ ╚████╔╝ ███████╗██║ ╚████║            ║
║              ╚═╝  ╚═╝╚═╝  ╚═╝  ╚═══╝  ╚══════╝╚═╝  ╚═══╝            ║
║                                                                      ║
║                         R A V E N E Y E                              ║
║{version}║
║                     SEE BEYOND THE SURFACE                           ║
║                                                                      ║
╚══════════════════════════════════════════════════════════════════════╝
    """
    lines = art.strip().splitlines()
    lines = ["║" + (f"v{TOOL_VERSION}".center(70) if line == "║{version}║"
                     else line[1:-1].ljust(70)) + "║"
             if line.startswith("║") else line for line in lines]
    print(Fore.MAGENTA + "\n" + "\n".join(lines) + Style.RESET_ALL)
    print(Fore.MAGENTA + "                 " + translate(state.config.get("language"), "MAIN HALL") + Style.RESET_ALL)
    print()

def ascii_anarchy() -> None:
    """Símbolo anarquista em bloco compacto para o Scanner de Vulnerabilidades."""
    _print_art(Fore.RED, r"""
              .-----------.
             /      A      \
            /     /\      \
           |     /  \      |
           |    /----\     |
           |   /      \    |
           |  /   /\   \   |
           | /   /__\   \  |
           |/              \|
           |----------------|
            \              /
             \____________/
""", "SCANNER")
