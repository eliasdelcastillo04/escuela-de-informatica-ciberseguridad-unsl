```text
 ██████╗██╗██████╗ ███████╗██████╗ ██╗      █████╗ ██████╗
██╔════╝██║██╔══██╗██╔════╝██╔══██╗██║     ██╔══██╗██╔══██╗
██║     ██║██████╔╝█████╗  ██████╔╝██║     ███████║██████╔╝
██║     ██║██╔══██╗██╔══╝  ██╔══██╗██║     ██╔══██║██╔══██╗
╚██████╗██║██████╔╝███████╗██║  ██║███████╗██║  ██║██████╔╝
 ╚═════╝╚═╝╚═════╝ ╚══════╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝╚═════╝
```

# ¿Cómo hackear un sistema y no morir en el intento?

Taller **Purple Team** de la **Escuela de Informática — Universidad Nacional de San Luis (UNSL)**.  
Plataforma autocontenida en Java 17 / Spring Boot para explotar vulnerabilidades reales en entorno controlado, parchar los controladores en vivo (`spring-boot-devtools`) y validar cada defensa con `./mvnw test`.

**[Landing del taller](https://eliasdelcastillo04.github.io/escuela-de-informatica-ciberseguridad-unsl/)** · **[Manual de laboratorio](LAB_MANUAL.md)** · **[Guía Codespaces](GUIA_ALUMNOS_CODESPACES.md)** · **[Slides SQLi](slides/sql-injection.html)**

---

## Módulos Purple Team

| Módulo | CWE | Vector Red Team | Mitigación Blue Team | Controlador |
| :--- | :--- | :--- | :--- | :--- |
| Certificados | `CWE-22` | Escape con `../` hacia `storage/confidential/flag.txt` | `Path.normalize()` + `startsWith(publicRoot)` | `FileController.java` |
| Acceso y directorio | `CWE-89` | Auth bypass booleano, `UNION SELECT` sobre `audit_secrets`, Blind SQLi | `PreparedStatement` parametrizado (`?`) | `UserController.java` |
| Mi Perfil | `CWE-79` | XSS Reflejado y Stored XSS evadiendo lista negra (`<details open ontoggle=...>`) | `Encode.forHtml()` + `Content-Security-Policy` | `ProfileController.java` |

> No existe interruptor de "modo seguro" en la interfaz web: los tres módulos inician vulnerables por defecto y solo se aseguran editando el código Java y corriendo `./mvnw test`.

---

## Puesta en marcha

### Opción A · GitHub Codespaces (sin instalaciones locales)
El repositorio incluye `.devcontainer/devcontainer.json` con **Java 17**, **Maven** y recarga automática. Seguí [GUIA_ALUMNOS_CODESPACES.md](GUIA_ALUMNOS_CODESPACES.md) y ejecutá:

```bash
./mvnw spring-boot:run
```

Abrí el puerto `8080` desde la pestaña **Ports** (si devuelve `HTTP 401`, cambiá Visibility de *Private* a *Public*).

### Opción B · Docker Compose
```bash
docker compose --profile dev up ciberlab-dev
```

En otra terminal, recompilá cambios Java o ejecutá las pruebas sin bajar el contenedor:
```bash
docker compose --profile dev exec ciberlab-dev mvn compile
docker compose --profile dev exec ciberlab-dev mvn test
```

### Opción C · Local con JDK 17+
```bash
./mvnw clean package -DskipTests
java -jar target/laboratorio-seguridad-web-1.0.0-SNAPSHOT.jar
```

Accedé al portal en `http://localhost:8080` y seguí el paso a paso completo en [LAB_MANUAL.md](LAB_MANUAL.md).

---

## Mapa de endpoints

| Método y ruta | Propósito | Notas de aislamiento |
| :--- | :--- | :--- |
| `GET /api/files/list` | Lista archivos públicos en `storage/public/` | Sandbox `storage/` |
| `GET /api/files/download?filename=...` | Descarga de constancias (`CWE-22`) | Límite 64 KB dentro de `storage/` |
| `POST /api/users/login` | Login SIU Guaraní (`CWE-89`) | Usuario H2 `CIBERLAB_RO` (solo lectura) |
| `GET /api/users/search?username=...` | Buscador del directorio (`UNION SELECT`) | `queryTimeout = 2s` |
| `GET /api/users/check?username=...` | Verificador booleano (`Blind SQLi`) | Solo devuelve `exists: true/false` |
| `GET /api/profile/greet?name=...` | Saludo HTML (`Reflected XSS`) | Sin escape ni CSP en baseline |
| `GET / POST / DELETE /api/profile/notes` | Muro de observaciones (`Stored XSS`) | Aislado por cabecera `X-Lab-Session` |
| `GET /api/quiz/{moduleId}` · `POST /api/quiz/submit` | Cuestionarios formativos (`m1`, `m2`, `m3`) | Evaluación por módulo |

---

## Cuentas de prueba (`users`)

| Rol | Usuario | Contraseña |
| :--- | :--- | :--- |
| `ADMIN` | `admin_sec` | `Admin2026!Sec#Key` |
| `PROFESSOR` | `mrodriguez` | `Mrod@UNSL99` |
| `STUDENT` | `agomez` | `GomezPass#2026` |
| `RESEARCHER` | `clopez` | `LopezSecret77` |
| `AUDITOR` | `auditor_interno` | `Aud1t0r_SecOps!` |

---

## Competencia CTF (Jornada 3)

Evaluación final en equipos de 1 a 3 integrantes en modalidad "ataque en curso" (**6 desafíos encadenados**, **750 puntos máximos**):

- `1A` (`100 pts`) y `1B` (`150 pts`) — Path Traversal (`CWE-22`)
- `2A` (`100 pts`) y `2B` (`150 pts`) — SQL Injection (`CWE-89`)
- `3A` (`100 pts`) y `3B` (`150 pts`) — Cross-Site Scripting (`CWE-79`)
- Pistas opcionales: `-25 pts` cada una (máximo 2 por desafío). Uso exclusivo de laboratorio autorizado, manual, presentación y glosario.

---

## Pruebas automatizadas

```bash
./mvnw clean test
```

Suite de **12 pruebas** en `CiberlabSecurityTests` (explotación Red Team, contención Blue Team, sandbox `storage/`, H2 `CIBERLAB_RO`, filtro blacklist y aislamiento XSS por sesión, ausencia de falsos positivos en el baseline vulnerable, cuestionarios, `/h2-console` deshabilitada y `RateLimitFilter`).

---

## Estructura del proyecto

```text
.
├── .devcontainer/devcontainer.json         # Java 17 + Maven para GitHub Codespaces
├── .github/workflows/
│   ├── ci.yml                              # CI: ./mvnw clean test + package
│   └── pages.yml                           # Deploy de landing/ en GitHub Pages
├── landing/                                # Landing page estática (Omarchy style)
│   ├── index.html
│   ├── styles.css
│   └── app.js
├── slides/
│   └── sql-injection.html                  # Presentación interactiva de SQL Injection
├── src/
│   ├── main/
│   │   ├── java/edu/unsl/ciberlab/
│   │   │   ├── CiberlabApplication.java
│   │   │   ├── config/
│   │   │   │   ├── DatabaseInitializer.java
│   │   │   │   └── RateLimitFilter.java
│   │   │   └── controller/
│   │   │       ├── FileController.java     # CWE-22
│   │   │       ├── UserController.java     # CWE-89
│   │   │       ├── ProfileController.java  # CWE-79
│   │   │       └── QuizController.java
│   │   └── resources/
│   │       ├── application.properties
│   │       └── static/
│   └── test/java/edu/unsl/ciberlab/
│       └── CiberlabSecurityTests.java      # 12 pruebas de seguridad
├── storage/
│   ├── confidential/flag.txt               # Objetivo CWE-22
│   └── public/
├── Dockerfile
├── docker-compose.yml
├── GUIA_ALUMNOS_CODESPACES.md
├── LAB_MANUAL.md
└── pom.xml
```

---

## Equipo docente

- **Profesora Responsable:** Alicia D. Castro (`adcastro@email.unsl.edu.ar`)
- **Alumnos Ayudantes:** Alberto Alume, Elias Del Castillo y Roque Santa
- **Institución:** Escuela de Informática — Universidad Nacional de San Luis (UNSL), Sala de Máquinas
