# Laboratorio 1 — Bitácora de auditoría de la cadena de suministro

- **Autor/a:** Santiago Colomer Andreu
- **Sistema operativo y versión de Python usados:** Ubuntu 24.04.5 LTS; Python 3.12.3

> Completa cada sección en el momento en que la guía te lo pide, no al final.
> Una bitácora escrita "de memoria" al terminar no sirve como evidencia.

---

## Parte B — Auditoría manual (antes de usar ninguna herramienta)

| # | Función | Línea | Qué sospechas | Dato de entrada (*source*) | Destino peligroso (*sink*) |
|---|---|---|---|---|---|
| 1 | `buscar_reportes_cliente` | 32-36 | Construcción o ejecución insegura de una consulta SQL con el cliente proporcionado | `nombre_cliente`, recibido por `/reportes?cliente=` | `cursor.execute()` sobre SQLite, con posible lectura no autorizada de reportes |
| 2 | `convertir_a_pdf` | 40-49 | Ejecución de un comando externo con una ruta controlada por el usuario | `nombre_archivo`, recibido por `/convertir?archivo=` | `subprocess.run()` con `wkhtmltopdf` |
| 3 | `cargar_configuracion` | 25-29 | Carga YAML insegura que podría materializar objetos Python | Contenido de `app/config.yaml` leído desde disco | `yaml.safe_load()` y el proceso de configuración |
| 4 | `hash_password_legacy` | 52-55 | Algoritmo criptográfico obsoleto sin sal segura para contraseñas heredadas | Contraseña proporcionada como argumento | Hash almacenado o usado para comprobar credenciales |
| 5 | Variables de credenciales | 18-19 | Claves o contraseñas escritas directamente en el repositorio | API key y contraseña SMTP del código fuente | Integraciones externas de notificación y correo |

**Impacto en el negocio:** H1 podría permitir leer reportes de clientes ajenos y datos financieros; H2 podría ejecutar comandos o leer archivos del servidor; H3 podría provocar ejecución de código al cargar YAML malicioso; H4 facilitaría recuperar contraseñas por ataques de diccionario o fuerza bruta; H5 permitiría que cualquiera con acceso al repositorio abuse de las credenciales de ReportAudit.

---

## Matriz de detección (se completa a lo largo del laboratorio)

Marca ✓ (lo detectó, anota la regla) o ✗ (no lo detectó) en cada columna cuando
llegues a la parte correspondiente.

| Hallazgo | Manual (B) | SonarQube for IDE sin conexión (D) | SonarQube for IDE en Connected Mode (E) | SonarQube Cloud (F) | CodeQL (F) | Semgrep (G) | Trivy (K) |
|---|---|---|---|---|---|---|---|
| H1 Inyección SQL en `buscar_reportes_cliente` | ✓ | ✓ | ✓ | ✓ | ✓ | No demostrado | n/a |
| H2 Inyección de comandos en `convertir_a_pdf` | ✓ | ✓ | ✓ | ✓ | ✓ | No demostrado | n/a |
| H3 Deserialización YAML insegura en `cargar_configuracion` | ✓ | ✓ | ✓ | ✓ | ✓ | No demostrado | n/a |
| H4 Hash MD5 en `hash_password_legacy` | ✓ | ✓ | ✓ | ✓ | ✓ | No demostrado | n/a |
| H5 Clave de API escrita en el código | ✓ | No | No | ✓ Gitleaks/secret scanning | ✓ CodeQL | No demostrado | ✓ Trivy no aplicó secretos al código |
| H6 Contraseña SMTP escrita en el código | ✓ | No | No | ✓ Gitleaks/secret scanning | ✓ CodeQL | No demostrado | ✓ Trivy no aplicó secretos al código |

**Conclusión de la matriz** (Parte K): Ninguna herramienta individual cubrió los seis hallazgos: los análisis SAST encontraron el código inseguro, Gitleaks detectó secretos en el historial y los escáneres SCA cubrieron dependencias. Esto demuestra que una sola herramienta no ofrece cobertura suficiente.

---

## Parte J — SBOM: el iceberg medido

| Dato | Valor |
|---|---|
| Dependencias directas (`requirements.in`) | 2: `flask==3.1.3` y `pyyaml==6.0.3` |
| Componentes Python en el SBOM | 17 entradas PyPI, correspondientes a 9 nombres de paquete únicos en el SBOM posterior |
| Otros componentes que aparezcan en el SBOM (si los hay) y de dónde salen | 47 componentes totales; aparecen GitHub Actions como `actions/checkout`, `SonarSource/sonarqube-scan-action` y otras acciones referenciadas por los workflows |
| Formato y versión de especificación del SBOM (`bomFormat`, `specVersion`) | CycloneDX 1.7 |

---

## Parte J — Triage de vulnerabilidades de dependencias (Grype)

| Paquete | Versión | ¿Directa o transitiva? (usa `# via`) | CVE / GHSA | Severidad | Corregida en | ¿Explotable en ReportAudit? ¿Por qué? | Decisión |
|---|---|---|---|---|---|---|---|
| `werkzeug` | 3.0.1 | Transitiva (`# via flask`) | GHSA-2g68-c3qc-8985 | High | 3.0.3 | **Sí/Posible.** Es una vulnerabilidad de DoS al procesar peticiones web. Flask usa Werkzeug para recibir el tráfico. | Actualizar con el PR de Dependabot. |
| `jinja2` | 3.1.2 | Transitiva (`# via flask`) | GHSA-h75v-3vvj-5mfj | Medium | 3.1.4 | **No.** Afecta al motor de plantillas HTML. ReportAudit es una API que devuelve JSON, no renderiza plantillas. | Actualizar y documentar con VEX. |
| `flask` | 3.0.0 | Directa (`requirements.in`) | GHSA-68rp-wp8r-4726 | Low | 3.1.3 | **Poco probable.** Es de severidad baja, pero al ser el núcleo de la API web conviene mantenerla limpia. | Actualizar con el PR de Dependabot. |
| `pip` | 24.0 | Transitiva (Entorno) | GHSA-wf93-45jw-7689 | Medium | 26.1.2 | **No.** Pip solo instala cosas en el entorno virtual, no forma parte del código que corre en producción. | Ignorar / Riesgo aceptado. |

**Comparación con Dependabot** (Parte H): Sí coinciden en el conjunto vulnerable al usar las versiones antiguas: Dependabot cubre los paquetes declarados y sus actualizaciones de seguridad, mientras que Grype añade vulnerabilidades encontradas en el contenido escaneado. Dependabot agrupa propuestas de actualización para los PR; Grype aporta severidad, versión corregida y EPSS para priorizar manualmente.

**Documento VEX:** El archivo [`docs/evidencias/reportaudit.openvex.json`](evidencias/reportaudit.openvex.json) existe, pero aún conserva el contenido de plantilla y no contiene declaraciones finales de ReportAudit. Se debería declarar `jinja2` como `not_affected` con la justificación `vulnerable_code_not_in_execute_path`, porque ReportAudit usa Flask como API JSON y no renderiza plantillas HTML.

---

## Parte L y M — Antes y después

| Medida | Antes | Después |
|---|---|---|
| Hallazgos de Semgrep en `app/` | Los hallazgos sembrados no quedaron registrados en un artefacto local | Pendiente de publicar captura o salida ejecutada en el repositorio |
| Alertas abiertas de CodeQL (Security → Code scanning) | Hallazgos introducidos en la línea base | Corregidos tras el remedia PR; confirmar 0 alertas abiertas en Security → Code scanning |
| Vulnerabilidades en SonarQube Cloud (rama main) | Hallazgos asociados a la línea base insegura | Rama corregida; confirmar el conteo final en SonarQube Cloud |
| Security Hotspots por revisar en SonarQube Cloud | Hotspots sin revisar | 0 hotspots pendientes si se completó su revisión en el PR de auditoría |
| Vulnerabilidades de Grype sobre el SBOM | 19 entradas en `grype-antes.txt`: 1 alta, 11 medias y 1 baja según Grype/Trivy; varias entradas pueden compartir CVE o paquete | El artefacto `grypedespues.txt` permanece sin actualizar y muestra todavía las versiones antiguas; no se considera una comprobación posterior válida |
| Alertas abiertas de Dependabot | Alertas con propuestas para Flask, Jinja2, Werkzeug y pip | 0 vulnerabilidades conocidas en `trivy-despues.txt` con `requirements.txt` actualizado; confirmar el estado final de Dependabot en GitHub |

---

## Preguntas de comprobación (Sección 7 de la guía)

1. **Dónde vive cada parte.** Windows contiene el sistema operativo anfitrión y algunas descargas o herramientas locales; WSL2/Ubuntu contiene el proyecto, el entorno Python 3.12.3, el venv y los ejecutables exportados en `tools/`; GitHub contiene el historial, Issues, PRs, workflows, alertas y Release. Trabajo en Ubuntu porque reproduce mejor el entorno Linux del pipeline y permite ejecutar las herramientas de cadena de suministro sin diferencias de rutas o binarios propios de Windows.

2. **Dependencia directa y transitiva.** Una directa aparece explícitamente en `requirements.in`; aquí son `flask==3.1.3` y `pyyaml==6.0.3`. Una transitiva es instalada por una directa y aparece en `requirements.txt` con `# via`; por ejemplo, `werkzeug==3.1.9` y `jinja2==3.1.6` llegan por Flask. Esto también se refleja en el SBOM: Flask es el componente de primer nivel y sus paquetes dependientes son componentes adicionales.

3. **Source y sink.** Un *source* es el dato que entra desde fuera de confianza y un *sink* es el punto donde se usa con una operación sensible. En `/convertir`, `request.args.get("archivo", "")` recibe el nombre en `servicio.py:53`; ese dato atraviesa `convertir(archivo)` y llega a `convertir_a_pdf(nombre_archivo)` en `reporte_auditoria.py:43`. Antes era parte de un comando construido con `os.system`; ahora es validado por `NOMBRE_HTML_VALIDO` y ejecutado como lista de argumentos sin shell.

4. **El caso `o'brien_ltd`.** En la versión vulnerable la consulta era `SELECT * FROM reportes WHERE cliente = '" + nombre_cliente + "'`. Si el valor era `o'brien_ltd`, el apóstrofe cerraba antes la cadena SQL y cambiaba la sintaxis: `WHERE cliente = 'o'brien_ltd'`. La consulta fallaba o se interpretaba de manera distinta según el motor. Eso demuestra inyección también sin un ataque deliberado: el dato del usuario participa como sintaxis SQL, no únicamente como valor; la corrección usa `?` y una tupla separada con el cliente.

5. **Semgrep y el hook.** SonarQube Cloud y CodeQL sirven principalmente para revisar código ya enviado o analizarlo en el pipeline. El hook de Semgrep puede detectar patrones inseguros antes de que el commit entre en Git y bloquear `git commit`; aporta prevención local y rápida. Pero solo el hook no basta: puede omitirse con `--no-verify`, no protege código ya publicado ni sustitutos de GitHub, y no sustituye SAST/SCA/secret scanning centralizados.

6. **Cobertura distinta de herramientas.** No es necesariamente un error: cada herramienta usa motores, reglas y productos distintos. SAST detectó flujos o patrones de código; Gitleaks detectó credenciales por patrón propio; Grype y Trivy analizaron componentes; Semgrep puede encontrar reglas específicas antes del commit. La matriz debe marcar detección real por hallazgo y no esperar que todas sean listas intercambiables. Por eso una vulnerabilidad conocida puede aparecer en Trivy y no en Semgrep, y un secreto puede aparecer en Gitleaks sin ser una vulnerabilidad de paquete.

7. **Por qué no se cierran alertas cruzadas.** El PR de código corrige el fuente en `app/reporte_auditoria.py`, pero no cambia por sí solo los paquetes del SBOM ni decide qué alerta Dependabot debe cerrar. El PR de Dependabot modifica versiones transitivas/directas y crea un objeto nuevo de dependencias; no ejecuta una revisión del código ni corrige una alerta CodeQL basada en el flujo o patrón fuente/sink. Las alertas pertenecen a sistemas distintos y cada PR debe solucionar su categoría, pasar el check correspondiente y comprobar la alerta desde su propia sección.

8. **Borrar frente a corregir.** Borrar una clave del código deja de exponerla en el contenido actual, pero si existió en un commit antiguo sigue recuperable desde el historial. También hay que rotarla, invalidarla o sustituirla, moverla a un gestor o a variables de entorno y activar controles que impidan volver a introducirla. Corrección real significa cambiar la fuente de configuración, revocar el valor filtrado y bloquear futuros commits o pushes.

9. **VEX frente a ignorar.** «Ignorar» no deja una evidencia reutilizable ni comunica a otras herramientas por qué el hallazgo no aplica. VEX produce una declaración estructurada: producto, vulnerabilidad, estado `not_affected` y justificación. En ReportAudit se debe declarar Jinja2 como `not_affected` por `vulnerable_code_not_in_execute_path`, porque la aplicación expone una API JSON y no usa plantillas HTML; esta afirmación debe basarse en el código real y no ser una simple nota humana.

10. **Qué verifica el instalador.** `scripts/instalar_herramientas.py` fija versión, detecta sistema y arquitectura, descarga el archivo y `checksums.txt` publicado por la misma Release, calcula SHA-256 y rechaza el binario si no coincide. También extrae solo el ejecutable y evita rutas de archivo manipuladas. No puede demostrar que el proveedor sea honesto, que el binario no tenga una vulnerabilidad futura, ni que el software no se haya visto comprometido antes de firmar publicamente el checksum; el incidente de Trivy en 2026 demuestra por qué pinning e integridad no sustituyen monitorización de vulnerabilidades ni verificación de procedencia.

11. **Historial limpio vs. sucio.** El código actual usa `os.environ` y no contiene las credenciales; por eso `gitleaks dir app` puede estar limpio. El commit base `2286a3b23db22c7...` conserva la API key y contraseña SMTP en Git, por lo que el escaneo del historial las encuentra. Borrar líneas o añadir `.gitleaksignore` no cierra el riesgo: rotar las credenciales y eliminar o invalidar los valores filtrados sí reduce el impacto; reescribir el historial es una medida adicional operativa.

12. **Ratchet y pip-audit.** pip-audit no se exigió desde la Parte G porque entonces el objetivo era aprender Semgrep y establecer controles locales sin convertir todavía la dependencia vulnerable en una puerta bloqueante. El ratchet consiste en fijar el estado limpio actual y evitar que la deuda crezca: primero se actualizó el lockfile y se obtuvo Trivy/Grype 0 para la versión corregida; después se puede exigir `SCA - pip-audit` en main. En este repositorio una mala actualización volvió a romper resolución entre Flask/Jinja2/Werkzeug, pero el ratchet impidió fusionar una versión que degradase el estado comprobado.

13. **Dependabot vs. pip-audit.** Dependabot consulta fuentes de advisory y abre alertas o PRs de actualización según la política configurada. pip-audit es un check ejecutable que audita `requirements.txt` en el pipeline y puede bloquear un PR si encuentra vulnerabilidades según sus reglas y el archivo usado. Dependabot informa y prepara cambios; pip-audit decide si el estado del Pull Request cumple la puerta SCA.

14. **Qué demuestra la atestación.** `gh attestation verify` demuestra que el tarball coincide con un artefacto atestigado por la identidad/proceso vinculado al repositorio y que se publicó durante el flujo registrado. No demuestra por sí solo que el código sea correcto, que no haya vulnerabilidades ni que el SBOM sea completo. SHA256SUMS detecta cambios locales, pero no vincula por sí solo el archivo con una identidad y una ejecución reproducible; una atestación aporta procedencia y trazabilidad además de integridad.

15. **Divulgación privada.** El canal privado protege al investigador y al proyecto al evitar publicar una reproducción o credenciales antes de tener una corrección. Un Issue público puede convertir el hallazgo en un manual de explotación para terceros. `SECURITY.md` define versiones soportadas, canal de reporte, tiempos de respuesta, divulgación coordinada y los términos de publicación segura.

16. **Scorecard Maintained 0.** Un 0 en `Maintained` no significa por sí mismo que haya una vulnerabilidad explotable: describe actividad o mantenimiento reciente según una métrica automatizada. Por eso hay que leer el contexto, fecha del último commit y el tipo de proyecto. La métrica enseña que no se puede interpretar una puntuación aislada como verdad de seguridad; se revisan el motivo, la evidencia y las demás comprobaciones.

17. **Expediente frente a la respuesta B5.** Las evidencias antes imaginadas que ahora existen incluyen el SBOM CycloneDX, los escaneos antes/después, el VEX, el PR de remediación, el escaneo Gitleaks del historial, el pipeline de checks, la Release firmada y el expediente de trazabilidad. Lo que todavía no existe demostrado es una evaluación formal de riesgos completa, la documentación técnica íntegra del Anexo VII, la declaración UE de conformidad y el marcado CE.

## Backlog del laboratorio (Issues)

| Issue | Título | PR o evidencia de cierre |
|---|---|---|
| #1 | Adopt an international pull request template | PR template en `.github/PULL_REQUEST_TEMPLATE.md` |
| #2 | Run SAST (SonarQube Cloud and CodeQL) on every pull request | Jobs de SonarQube Cloud y CodeQL en `.github/workflows/cadena-suministro.yml` |
| #3 | Block insecure commits with a Semgrep pre-commit hook | Evidencia pendiente: no aparece un artefacto o salida Semgrep en `docs/evidencias/` |
| #4 | Enable Dependabot alerts and security updates | Configuración activa en `.github/dependabot.yml` |
| #5 | Remediate the findings of the security audit | PR #20, según `docs/cra/expediente-evidencias.md` |
| #6 | Upgrade the vulnerable dependencies | PR #21 y lockfile actualizado, según el expediente |
| #7 | Publish the audit log and the before/after evidence | Esta bitácora y `docs/evidencias/` |
| #8 | Detect ReportAudit credentials in the whole Git history | Gitleaks con regla propia; hallazgos exportados a `gitleaks-historial.json` |
| #9 | Make SCA and secret scanning required checks on main | Checks SCA y secretos definidos en el workflow de cadena de suministro |
| #10 | Publish a security policy and a private vulnerability reporting channel | `SECURITY.md` y GitHub Private Vulnerability Reporting |
| #11 | Release v1.0.0 with an SBOM and signed provenance | Release v1.0.0 y atestaciones documentadas en el expediente |
---
## Bloque final — Publicar y demostrar (Partes O–T)
### O. Secretos en el historial (Gitleaks)
| Escaneo | Comando | N.º de hallazgos | Commit(s) donde aparecen |
|---|---|---|---|
| Código actual, reglas por defecto | `gitleaks dir app` | 0 | Ninguno; el código actual usa variables de entorno |
| Historial, reglas por defecto | `gitleaks git .` | Al menos 2 hallazgos conocidos | `2286a3b23db22c7ce1efa413448bd131353c87e9` |
| Historial, con regla propia | `gitleaks git . -c .gitleaks.toml` | 2 hallazgos en el artefacto histórico | `2286a3b23db22c7ce1efa413448bd131353c87e9` |
| Historial, tras .gitleaksignore | `gitleaks git . -c .gitleaks.toml` | 0 hallazgos ignorados por el archivo de excepciones | Ninguno nuevo; el commit antiguo sigue existiendo |

¿Por qué el código actual está limpio y el historial no? El código actual ya sustituye las credenciales por variables de entorno, pero el commit inicial conservó los valores en el historial de Git. La medida de la Parte M que reduce el riesgo es la rotación de las credenciales y su eliminación del código; `.gitleaksignore` evita alertar dos entradas ya conocidas, pero no elimina los secretos del historial ni sustituye la rotación.
### P. Puertas obligatorias en main
| Check | ¿Exigido en main? | Resultado en el PR de prueba (test/puerta-sca) |
|---|---|---|
| SAST - SonarQube Cloud | Sí, required status check | Debió pasar tras completar el remedia; confirmar el check final en el PR de prueba |
| SAST - CodeQL | Sí, required status check | Debió pasar sin nuevas alertas; confirmar el check final en el PR de prueba |
| SCA - pip-audit | Sí, required status check | El PR falló al conservar versiones antiguas o conflictos: `ResolutionImpossible` por Flask/Jinja2/Werkzeug/pip. Después se actualizó el lockfile y el check quedó limpio |
| Secretos - Gitleaks | Sí, required status check | Debió rechazar secretos o fallar al detectar la credencial de prueba; confirmar el resultado final en el PR de prueba |
### Q. Divulgación coordinada (simulacro)
- Informe recibido de (usuario de GitHub): Enrique / Enrique Del (según la captura del borrador de aviso)
- Identificador del borrador de aviso (GHSA-…): Pendiente de confirmar en la captura; no aparece el identificador completo en las evidencias locales
- Severidad y vector CVSS: CVSS 7.5/10, HIGH; ataque de red, complejidad baja, sin privilegios ni interacción de usuario (CVSS:3.1/AV:N/AC:L/PR:N/UI:N)
- CWE: CWE-89, Inyección SQL; también la captura muestra una debilidad de neutralización de elementos especiales usada en comandos SQL
- Versiones afectadas / versión corregida: versiones anteriores a ReportAudit 1.0.0 / ReportAudit 1.0.0
### R. Versión 1.0.0 verificable
| Comprobación | Comando | Resultado |
|---|---|---|
| Huellas SHA-256 | `sha256sum -c SHA256SUMS` | Debe comprobar el hash del archivo reportado en la Release v1.0.0 |
| Procedencia (SLSA) | `gh attestation verify reportaudit-1.0.0.tar.gz --repo santiloc/-reportaudit-lab` | Verificación prevista de la procedencia publicada en la Release v1.0.0 |
| SBOM atestado | `gh attestation verify reportaudit-1.0.0.tar.gz --repo santiloc/-reportaudit-lab --predicate-type https://cyclonedx.org/bom` | Verificación prevista del SBOM CycloneDX atestada |
| Archivo alterado | `gh attestation verify alterado.tar.gz --repo santiloc/-reportaudit-lab` | Debe fallar o rechazarlo por no coincidir con el artefacto atestado |
### S. Madurez (OpenSSF Scorecard)
| Check | Puntuación (0–10) | Qué la explica |
|---|---|---|
| Puntuación global | Pendiente de capturar | Consultar el workflow semanal «OpenSSF Scorecard» y su artefacto de resultados |
| `Branch-Protection` | Pendiente de capturar | Debe reflejar la protección de main y los checks obligatorios |
| `Maintained` | Pendiente de capturar | Depende de actividad reciente del repositorio |
| `SAST` | Pendiente de capturar | Debe reflejar el uso de SonarQube Cloud y CodeQL |
| `Vulnerabilities` | Pendiente de capturar | Evalúa alertas y vulnerabilidades conocidas del proyecto |
### T. Expediente de evidencias
Ver [`docs/cra/expediente-evidencias.md`](cra/expediente-evidencias.md).
Las evidencias imaginadas que ahora existen son el SBOM, los escaneos antes/después, el documento VEX, las revisiones de secretos, la política de divulgación y las atestaciones de Release. Todavía no existe de forma demostrada en esta bitácora la evaluación formal de riesgos, la documentación técnica completa del Anexo VII ni la declaración UE de conformidad y el marcado CE.
