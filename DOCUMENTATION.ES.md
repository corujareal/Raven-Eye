[← Raven Eye](README.ES.md)

# Raven Eye 6.6.6 · Documentación

## Instalación y diagnóstico

Utiliza Python de la versión 3.11 a la 3.14. Desde el directorio del proyecto, comprueba las rutas y dependencias con `sh installer/install.sh --dry-run`. Ejecuta `sh installer/install.sh` para instalarlo en tu cuenta. Los paquetes del sistema y el comando global pueden requerir autorización. Un comando global no garantiza privilegios de administrador.

| Comando | Resultado |
| --- | --- |
| `raven` | Abre el menú principal |
| `raven --version` | Muestra la versión |
| `raven doctor` | Comprueba el entorno local |
| `raven doctor --json` | Muestra el diagnóstico en JSON |
| `raven database --integrity` | Comprueba la base de datos local |
| `raven report --version` | Enumera los formatos de salida |

El campo `filesystem.database_path_ready` de `raven doctor --json` indica si la ruta configurada parece utilizable. El diagnóstico no crea directorios. Para comprobar una base de datos existente, usa `raven database --integrity`. La comprobación abre SQLite en modo de solo lectura y devuelve `integrity=OK` si se completa correctamente. Si el archivo falta, está vacío o no se puede leer, devuelve `integrity=FAILED` sin crear ni reinicializar la base de datos. La comprobación de la base de datos solo requiere la biblioteca estándar de Python con soporte para SQLite.

El menú principal y `doctor` muestran el UID efectivo cuando el sistema lo proporciona. En el JSON, `environment.effective_uid` identifica la cuenta que ejecuta el proceso. El campo `filesystem.settings_readable` indica si se pudo cargar la configuración o usar los valores predeterminados al faltar el archivo. Si el valor es verdadero, `filesystem.log_path_ready` estima si se puede escribir y rotar el registro. El valor `null` indica que el registro está desactivado. Estas comprobaciones no modifican los permisos.

La vista previa del instalador avisa cuando se conservará el comando global existente. Tanto la vista previa como la instalación comprueban el marcador del lanzador y el archivo `raven.home`, si existe. Ambos conservan los comandos no reconocidos, los archivos con enlaces y las referencias a otras instalaciones. La cuenta del instalador y la comprobación de versión no determinan qué cuenta ejecutará una sesión posterior.

En Linux, si está disponible `sha256sum`, la vista previa reconoce una copia sin modificar del adaptador opcional `raven-system` de diciembre de 2026. Este adaptador ejecuta toda la aplicación con la cuenta de origen, incluso con `sudo`. Si falta el lanzador personal, el inicio se interrumpe antes de ejecutar Python. El aviso identifica el archivo del destino global. No permite determinar qué archivo eligió el sistema en otra sesión.

El instalador y los mensajes del lanzador usan inglés de forma predeterminada. Establece `RAVENEYE_LANG` en `es`, `en`, `pt` o `ru` para elegir el idioma de instalación, actualización y recuperación. El sistema operativo y las herramientas externas usan sus propias preferencias de idioma. Para ver la simulación en español, usa `RAVENEYE_LANG=es sh installer/install.sh --dry-run`.

Usa rutas absolutas sin enlaces simbólicos, barras repetidas ni barra final. El instalador conserva los directorios de trabajo de Git y rechaza un archivo `raven.home` sin el comando correspondiente. Si falla la comprobación, revisa los destinos antes de volver a intentarlo.

Si una actualización falla o recibe `TERM` antes de terminar, el instalador intenta restaurar los archivos anteriores, incluido el inventario de desinstalación. Si falla la restauración, conserva la copia de seguridad indicada en el mensaje. Un apagado brusco o `SIGKILL` impide la recuperación automática.

## Idioma y preferencias

Abre **2 → 33**. Elige **1** para inglés, **2** para portugués, **3** para español o **4** para ruso. **00** cancela la selección. Pulsa **32** para guardar. Al salir, el programa también intenta guardar e indica el resultado. La ayuda, la versión, los diagnósticos, el visor de registros y los PDF de la misma sesión usan el idioma elegido al instante. Un proceso nuevo usa la preferencia guardada. El comando `doctor` comprueba las rutas guardadas en disco aunque la sesión muestre los resultados en otro idioma. Los comandos y las claves de los archivos estructurados se conservan.

Si otra sesión modifica o elimina el archivo de configuración, Raven Eye cancela el guardado. Los cambios pendientes solo se mantienen hasta que salgas. Reinicia el programa para cargar la configuración actual y vuelve a aplicar los cambios que quieras mantener. Si otra sesión está guardando, espera a que termine antes de volver a intentarlo.

Raven Eye conserva el archivo de configuración de solo lectura. El campo `filesystem.settings_path_ready` de `raven doctor --json` indica si los permisos del archivo y del directorio parecen permitir el guardado. La comprobación deja ambos intactos. Si el propietario no puede leer o escribir el nuevo archivo privado, se cancela el guardado y se conserva la configuración anterior. El ZIP del código fuente y el instalador excluyen los archivos temporales de configuración.

En **2 → 31**, el terminal oculta las claves de API mientras escribes. Si la entrada oculta no está disponible, se conserva la clave actual. Pulsar Enter con el campo vacío borra la preferencia. Usa **9** para guardar. Las variables de entorno siguen teniendo prioridad.

## Informes y registros

En **1 → 6**, escribe `export` para elegir el origen, el formato y el destino. Para convertir un informe JSON de Raven Eye a HTML, usa `raven report resultado.json -f html -o resumen.html`. Elige un archivo de destino nuevo. La conversión funciona sin conexión. El lector admite `grep`, `head`, `tail`, `watch` y `delete`. La confirmación literal `SIM` mueve el archivo a `.raveneye_trash/`.

Para ver, convertir o exportar un informe o registro, elige un archivo normal de tu cuenta sin enlaces simbólicos ni enlaces físicos adicionales. Si el origen cambia durante la lectura, la operación se cancela. Vuelve a intentarlo con una copia estable. Los archivos de texto pueden contener registros JSON. El lector oculta los campos JSON incompletos y enmascara los valores sensibles de los registros reconocidos.

Usa `watch` para seguir un registro activo. Si el archivo no existe al iniciar, el lector muestra un error y termina. Durante la rotación espera el nuevo archivo. En los registros de texto, el lector oculta las líneas con UTF-8 no válido. La exportación indica el número de la primera línea afectada y cancela la escritura.

La papelera debe pertenecer a tu cuenta y solo tú debes tener acceso a ella. Raven Eye rechaza archivos con varios enlaces físicos y rutas con enlaces simbólicos. Al mover un archivo entre sistemas de archivos, primero comprueba que la copia esté completa y que el original no haya cambiado.

Elige un nombre nuevo al exportar registros a CSV, JSONL o PDF. Raven Eye conserva los archivos existentes y restringe el acceso al archivo nuevo a su propietario. Los PDF generados desde el menú usan el idioma de la sesión, incluso antes de guardar las preferencias. Al copiar un PDF existente, se conserva su contenido.

Los títulos de TXT, HTML, Markdown y PDF usan el idioma de la sesión o la preferencia guardada. Las columnas de CSV y las claves de JSON se mantienen estables. Para el ruso se necesita una fuente local con caracteres cirílicos, como DejaVu Sans o Noto Sans, en estilos normal y negrita. El PDF se genera sin conexión.

## Datos locales

La aplicación instalada guarda `raven_eye_config.json` en `~/.config/raveneye/`, `raveneye.db` y `reports/` en `~/.local/share/raveneye/` y el registro en `~/.local/state/raveneye/`. Las rutas absolutas de `XDG_CONFIG_HOME`, `XDG_DATA_HOME` y `XDG_STATE_HOME` sustituyen las bases correspondientes. El código fuente usa el directorio de trabajo. Las claves se guardan en Base64 sin cifrado. Es preferible usar [variables de entorno](docs/api-integrations.md).

Cuando un directorio depende de `HOME`, la aplicación exige una ruta absoluta. Si la variable no está definida, consulta el directorio personal de la cuenta. Si está vacía o contiene una ruta relativa, la aplicación rechaza las rutas que dependen de ella. El campo `filesystem.invalid_home` de `raven doctor --json` indica este problema.

Usa rutas distintas para la configuración, la base de datos y el registro. Reserva también los sufijos `-wal`, `-shm` y `-journal` de SQLite y las copias `.1`, `.2` y `.3` del registro. Si `filesystem.storage_paths_conflict` vale `true`, corrige las rutas antes de escribir. El valor `null` indica que no se pudo completar la comparación.

Reserva `.env` para las variables de entorno. En `raven doctor --json`, `filesystem.log_files_private` vale `false` si el registro o alguna copia permite el acceso al grupo o a otros usuarios. El valor `null` indica que el registro está desactivado, no hay archivos o falló la comprobación. El diagnóstico conserva los permisos. Al abrir el registro, la aplicación restringe el acceso a los archivos de la cuenta sin conceder permisos adicionales al propietario.

La rotación usa enlaces físicos en el mismo directorio. Si se sustituye el registro o cambia una copia durante la sesión, la aplicación avisa y detiene la escritura o la rotación afectada. Revisa los archivos antes de reiniciar. Si un segundo fallo impide la recuperación, conserva cualquier archivo `.raveneye-rotation-*.log` para recuperar el historial.

Para seguir usando datos del directorio de trabajo anterior, define `RAVENEYE_PORTABLE=1` en ese directorio. La actualización conserva los archivos en su ubicación original.

En `raven doctor --json`, `filesystem.database_files_private` vale `false` si la base o algún archivo auxiliar permite el acceso al grupo o a otros usuarios. El valor es `null` si no hay archivos o no se pueden comprobar los permisos. El diagnóstico y la comprobación de integridad conservan los permisos. Antes de abrir una base antigua para escribir, RavenEye comprueba una copia privada y restringe el acceso a los archivos expuestos a su propietario (`0600`). La operación conserva el propietario y no concede permisos adicionales.

La comprobación de SQLite usa una copia temporal privada de la base y del WAL. Reserva espacio para ambos archivos. La comprobación puede fallar si la base cambia durante la copia o necesita recuperación. El desinstalador conserva los archivos adicionales o modificados. Si falta el inventario, se conserva la carpeta.

Consulta los cambios con `sh installer/uninstall.sh --dry-run`. Para desinstalar el programa de tu cuenta, usa `sh installer/uninstall.sh`.

La vista previa comprueba el inventario si existe. La desinstalación se cancela si el inventario no es válido, un archivo de control tiene enlaces adicionales o el archivo `raven.home` existente no contiene una única línea con la ruta de instalación. Revisa las rutas y haz una copia de seguridad de los datos antes de volver a intentarlo.

El desinstalador lee el idioma guardado si Python 3 está disponible. Para elegir otro idioma, usa `RAVENEYE_LANG=es sh installer/uninstall.sh --dry-run`. Se conservan las copias de Git y los directorios sin una marca de instalación válida.

[Eventos JSONL](docs/scan-event-log-v1.md#español) · [Notas de actualización](MIGRATION.md#español)
