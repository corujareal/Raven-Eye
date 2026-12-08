from __future__ import annotations

"""Todas as artes ASCII exibidas nos menus."""


import shutil

from raveneye_pkg.terminal import Fore, Style
from raveneye_pkg import state
from raveneye_pkg.constants import TOOL_VERSION


# ==================================================================
# ASCII ARTS
# ==================================================================
def ascii_raven_eye_logo() -> None:
    """Logo principal RavenEye — olho vermelho."""
    print(Fore.RED + r"""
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
    """ + Style.RESET_ALL)
    print(Fore.WHITE + "          See Beyond the Surface v" + TOOL_VERSION + Style.RESET_ALL)
    print()


def ascii_spider_web() -> None:
    """Marca tribal para Web Crawler Mapeamento."""
    print(Fore.LIGHTWHITE_EX + r"""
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
    """ + Style.RESET_ALL)


def ascii_skull() -> None:
    """Caveira deformada para Web Crawler Ofensivo."""
    print(Fore.YELLOW + r"""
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
    """ + Style.RESET_ALL)


def ascii_bruteforce() -> None:
    """Centopeia para Bruteforce."""
    print(Fore.WHITE + r"""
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
    """ + Style.RESET_ALL)


def ascii_eye_double_pupil() -> None:
    """Olho de duas pupilas para o modulo Nmap."""
    print(Fore.CYAN + r"""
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
    """ + Style.RESET_ALL)


def ascii_radiation() -> None:
    """Caveira de bode para NUKE."""
    print(Fore.RED + r"""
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
    """ + Style.RESET_ALL)


def ascii_book() -> None:
    """Livro para Leitura de Logs."""
    print(Fore.CYAN + r"""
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
    """ + Style.RESET_ALL)


def ascii_books_stack() -> None:
    """Pilha de livros para Google Hacking."""
    print(Fore.CYAN + r"""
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
    """ + Style.RESET_ALL)


def ascii_main_hall() -> None:
    """Salão Principal: banner de alta visibilidade e leitura rápida."""
    if shutil.get_terminal_size(fallback=(80, 24)).columns < 72:
        print(Fore.MAGENTA + "\nRAVENEYE" + Style.RESET_ALL)
        print(Fore.WHITE + f"v{TOOL_VERSION}" + Style.RESET_ALL)
        print(Fore.MAGENTA + "SALAO PRINCIPAL" + Style.RESET_ALL)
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
    print(Fore.MAGENTA + "                 SALAO PRINCIPAL" + Style.RESET_ALL)
    print()

def ascii_anarchy() -> None:
    """Símbolo anarquista em bloco compacto para o Scanner de Vulnerabilidades."""
    print(Fore.RED + r"""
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
""" + Style.RESET_ALL)
