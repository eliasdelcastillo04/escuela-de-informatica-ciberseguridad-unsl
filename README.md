# 🛡️ Laboratorio de Seguridad en Aplicaciones Web — UNSL (Purple Team)

Plataforma autocontenida de entrenamiento en ciberseguridad web para el **Taller de Seguridad Web (Días 1 y 2)** de la **Escuela de Informática de la Universidad Nacional de San Luis (UNSL)**.

El entorno está diseñado para ejecutarse en **GitHub Codespaces** o de forma local, permitiendo que cada estudiante ataque las vulnerabilidades reales en el navegador, parchee el código fuente Java en vivo (con recarga automática vía `spring-boot-devtools`) y verifique sus defensas con `./mvnw test`.

🌐 **Landing page del taller (GitHub Pages):** https://eliasdelcastillo04.github.io/escuela-de-informatica-ciberseguridad-unsl/

---

## 📌 Módulos del Taller

1. **Certificados (`CWE-22` — Path Traversal)**:
   - Escape de directorio (`/storage/public/` ➔ `/storage/confidential/flag.txt`).
   - Remediación en `FileController.java` con `Path.normalize()` y `startsWith()`.
   - Cuestionario formativo interactivo.
2. **Acceso y Directorio (`CWE-89` — SQL Injection)**:
   - **Login SIU (`POST /api/users/login`)**: Auth Bypass booleano.
   - **Buscador del Directorio (`GET /api/users/search`)**: Extracción `UNION SELECT` sobre `audit_secrets`.
   - **Verificador Silencioso (`GET /api/users/check`)**: Inferencia booleana (Blind SQLi).
   - Remediación en `UserController.java` con `PreparedStatement`.
3. **Mi Perfil (`CWE-79` — Cross-Site Scripting)**:
   - **XSS Reflejado (`GET /api/profile/greet`)**: Ejecución en el DOM sin escape ni CSP.
   - **XSS Almacenado (`POST /api/profile/notes`)**: Filtro ingenuo de lista negra (`<script`, `<img`, `onerror` → `[filtrado]`) evadible con `<svg onload=...>` o `<details open ontoggle=...>`; persistencia en H2 aislada por `X-Lab-Session`.
   - Remediación en `ProfileController.java` con OWASP Java Encoder (`Encode.forHtml()`) y `Content-Security-Policy`.

---

## 🔑 Cuentas de Prueba en Base de Datos (`users`)

| Rol | Usuario | Contraseña |
| :--- | :--- | :--- |
| `ADMIN` | `admin_sec` | `Admin2026!Sec#Key` |
| `PROFESSOR` | `mrodriguez` | `Mrod@UNSL99` |
| `STUDENT` | `agomez` | `GomezPass#2026` |
| `RESEARCHER` | `clopez` | `LopezSecret77` |
| `AUDITOR` | `auditor_interno` | `Aud1t0r_SecOps!` |

---

## 🛠️ Puesta en Marcha

### Opción A: GitHub Codespaces (Recomendada para el Taller)
El repositorio incluye `.devcontainer/devcontainer.json` con **Java 17**, **Maven** y recarga automática (`spring-boot-devtools`) al editar archivos `.java`:

```bash
./mvnw spring-boot:run
```
El puerto `8080` se reenvía automáticamente. Edita los controladores Java para aplicar los parches y verifica con `./mvnw test`.

### Opción B: Ejecución Local con Java 17 / Maven
```bash
./mvnw clean package -DskipTests
java -jar target/laboratorio-seguridad-web-1.0.0-SNAPSHOT.jar
```

### Opción C: Docker Compose
```bash
docker compose up --build -d
```

Accede a `http://localhost:8080`.

---

## 🗺️ Mapa de Endpoints de la API

- `GET /api/files/list` — Lista los documentos públicos en `storage/public/`.
- `GET /api/files/download?filename=...` — Descarga de constancias (`CWE-22`, con sandbox confinado a `storage/`).
- `POST /api/users/login` — Autenticación SIU Guaraní (`CWE-89`, usuario H2 `CIBERLAB_RO` de solo lectura).
- `GET /api/users/search?username=...` — Buscador del directorio (`UNION SELECT` sobre `audit_secrets`).
- `GET /api/users/check?username=...` — Verificador booleano (`Blind SQLi`).
- `GET /api/profile/greet?name=...` — Saludo HTML (`Reflected XSS`).
- `GET /api/profile/notes` / `POST /api/profile/notes` / `DELETE /api/profile/notes` — Notas (`Stored XSS` con filtro blacklist evadible y aislamiento por `X-Lab-Session`).
- `GET /api/quiz/{moduleId}` / `POST /api/quiz/submit` — Cuestionarios (`m1`, `m2`, `m3`).

> **Nota sobre remediación:** No existe parámetro `mode=vuln|safe` en la API. Los 3 módulos arrancan vulnerables por defecto y se remedian editando `FileController.java`, `UserController.java` y `ProfileController.java` según [LAB_MANUAL.md](LAB_MANUAL.md) (ver también [GUIA_ALUMNOS_CODESPACES.md](GUIA_ALUMNOS_CODESPACES.md)).

---

## 📂 Estructura del Proyecto

```text
.
├── .devcontainer/
│   └── devcontainer.json               # Entorno Java 17 + Maven para GitHub Codespaces
├── .github/workflows/
│   └── ci.yml                          # Integración continua (./mvnw test)
├── slides/
│   └── sql-injection.html              # Material de apoyo del taller
├── src/
│   ├── main/
│   │   ├── java/edu/unsl/ciberlab/
│   │   │   ├── CiberlabApplication.java
│   │   │   ├── config/
│   │   │   │   ├── DatabaseInitializer.java  # Esquema H2, datos iniciales y usuario RO
│   │   │   │   └── RateLimitFilter.java      # Limitador de peticiones HTTP
│   │   │   └── controller/
│   │   │       ├── FileController.java       # Módulo 1: CWE-22 (Path Traversal)
│   │   │       ├── UserController.java       # Módulo 2: CWE-89 (SQL Injection)
│   │   │       ├── ProfileController.java    # Módulo 3: CWE-79 (XSS Reflejado y Almacenado)
│   │   │       └── QuizController.java       # Cuestionarios formativos
│   │   └── resources/
│   │       ├── application.properties
│   │       └── static/
│   │           ├── index.html                # Portal interactivo SIU Guaraní (Purple Team)
│   │           └── images/bliss.png
│   └── test/java/edu/unsl/ciberlab/
│       └── CiberlabSecurityTests.java        # Suite de 12 pruebas automatizadas
├── storage/
│   ├── confidential/
│   │   └── flag.txt                          # Archivo objetivo para CWE-22
│   └── public/
│       ├── politica_seguridad.txt
│       └── reporte_auditoria_2026.txt
├── Dockerfile
├── docker-compose.yml
├── GUIA_ALUMNOS_CODESPACES.md
├── LAB_MANUAL.md
└── pom.xml
```

---

## 🧪 Pruebas Automatizadas

```bash
./mvnw clean test
```
Suite de **12 pruebas** de seguridad en `CiberlabSecurityTests` (Red Team, límite de sandbox `storage/`, Read-Only H2 `CIBERLAB_RO`, filtro blacklist y aislamiento XSS por sesión, ausencia de falsos positivos de remediación en el baseline vulnerable, cuestionarios, `/h2-console` deshabilitada y `RateLimitFilter`).
