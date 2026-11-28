# Expediente de evidencias — ReportAudit 1.0.0

- **Repositorio:** https://github.com/santiloc/-reportaudit-lab
- **Versión:** v1.0.0
- **Fecha:** 2026-11-28
- **Responsable:** Santiago Colomer

> Índice de evidencias frente a la Cyber Resilience Act (Reglamento (UE) 2024/2847).
> No es una declaración de conformidad: dice qué está demostrado y cómo comprobarlo.

| # | Requisito | Referencia | Evidencia en ReportAudit | Enlace | Cómo lo verifica un tercero |
|---|---|---|---|---|---|
| 1 | Sin vulnerabilidades explotables conocidas al publicar | Anexo I, Parte I, 2.a | Checks SAST y SCA en verde en el commit de v1.0.0; Grype y Trivy «después»; VEX | https://github.com/santiloc/-reportaudit-lab/tree/v1.0.0/docs/evidencias | Revisar `grype-despues.txt`, `trivy-despues.txt` y ejecutar `pip-audit -r requirements.txt` |
| 2 | Configuración segura por defecto | Anexo I, Parte I, 2.b | PR de auditoría (`yaml.safe_load`, secretos fuera del código); hotspots revisados | https://github.com/santiloc/-reportaudit-lab/pull/20 | Revisar el diff de `app/reporte_auditoria.py` en el PR #20 |
| 3 | Protección frente a accesos no autorizados | Anexo I, Parte I, 2.d | Credenciales en variables de entorno; regla propia de Gitleaks; push protection | https://github.com/santiloc/-reportaudit-lab/pull/23 | Ejecutar `gitleaks git -c .gitleaks.toml .` sobre el repositorio |
| 4 | Identificar y documentar los componentes (SBOM) | Anexo I, Parte II, 1 | SBOM CycloneDX atestado en la Release v1.0.0 | https://github.com/santiloc/-reportaudit-lab/releases/tag/v1.0.0 | Descargar `reportaudit-sbom.cdx.json` y ejecutar `gh attestation verify reportaudit-1.0.0.tar.gz --repo santiloc/-reportaudit-lab --predicate-type https://cyclonedx.org/bom` |
| 5 | Corregir las vulnerabilidades sin demora | Anexo I, Parte II, 2 | Dependabot activo; PR de dependencias fusionado; puerta SCA obligatoria | https://github.com/santiloc/-reportaudit-lab/pull/21 | Comprobar `.github/dependabot.yml` y el check `SCA - pip-audit` en `.github/workflows/cadena-suministro.yml` |
| 6 | Pruebas y revisiones periódicas | Anexo I, Parte II, 3 | Pipeline en cada PR; Scorecard semanal | https://github.com/santiloc/-reportaudit-lab/actions | Consultar las ejecuciones en la pestaña Actions (`Cadena de suministro segura` y `Scorecard (OpenSSF)`) |
| 7 | Información sobre vulnerabilidades corregidas | Anexo I, Parte II, 4 | Borrador privado del simulacro `GHSA-mr93-23w9-987c`, CWE-89 y severidad HIGH CVSS 7.5; no publicado ni con CVE solicitado | https://github.com/santiloc/-reportaudit-lab/security/advisories | Revisar el borrador GHSA en Security → Advisories (requiere acceso de colaborador) |
| 8 | Política de divulgación coordinada | Anexo I, Parte II, 5 | `SECURITY.md` y canal privado activado | https://github.com/santiloc/-reportaudit-lab/security/policy | Abrir la pestaña Security → Policy del repositorio |
| 9 | Dirección de contacto para vulnerabilidades | Anexo I, Parte II, 6 | `SECURITY.md` → Report a vulnerability | https://github.com/santiloc/-reportaudit-lab/security/advisories/new | Verificar que el botón `Report a vulnerability` está activo en la pestaña Security |
| 10 | Distribución segura de las actualizaciones | Anexo I, Parte II, 7 | Release firmada: `SHA256SUMS` y procedencia Sigstore | https://github.com/santiloc/-reportaudit-lab/releases/tag/v1.0.0 | Ejecutar `sha256sum -c SHA256SUMS` y `gh attestation verify reportaudit-1.0.0.tar.gz --repo santiloc/-reportaudit-lab` |
| 11 | Período de soporte declarado | Art. 13.8 | `SECURITY.md` → Supported versions (soporte hasta 2031-10-31) | https://github.com/santiloc/-reportaudit-lab/blob/main/SECURITY.md | Leer la tabla `Supported versions` en `SECURITY.md` |
| 12 | Trazabilidad: cada cambio nace de un Issue y entra por un PR revisado | Buena práctica (no es un requisito literal) | Milestone «Lab 1 - Secure supply chain» con sus 13 Issues cerrados; PRs aprobados; protección de `main` | https://github.com/santiloc/-reportaudit-lab/milestones | Revisar el milestone cerrado al 100 % y los PRs en Pull requests → Closed |

## Lo que este expediente todavía no incluye

La evaluación de riesgos documentada, la documentación técnica completa del Anexo VII, la declaración UE de conformidad y el marcado CE.
