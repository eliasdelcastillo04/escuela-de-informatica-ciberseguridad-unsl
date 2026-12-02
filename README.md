# 🛡️ Laboratorio de Seguridad en Aplicaciones Web — UNSL (Purple Team)

Plataforma autocontenida de entrenamiento en ciberseguridad web para el **Taller de Seguridad Web (Días 1 y 2)** de la **Escuela de Informática de la Universidad Nacional de San Luis (UNSL)**.

El entorno está diseñado para ejecutarse en **GitHub Codespaces** o de forma local, permitiendo que cada estudiante ataque las vulnerabilidades reales en el navegador, parchee el código fuente Java en vivo (con recarga automática vía `spring-boot-devtools`) y verifique sus defensas con `./mvnw test`.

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
- `GET /api/files/download?filename=...&mode=vuln|safe` — Descarga de constancias (`CWE-22`).
- `POST /api/users/login` — Autenticación SIU Guaraní (`CWE-89`).
- `GET /api/users/search?username=...&mode=vuln|safe` — Buscador del directorio (`UNION SELECT`).
- `GET /api/users/check?username=...&mode=vuln|safe` — Verificador booleano (`Blind SQLi`).
- `GET /api/profile/greet?name=...&mode=vuln|safe` — Saludo HTML (`Reflected XSS`).
- `GET /api/profile/notes` / `POST /api/profile/notes` / `DELETE /api/profile/notes` — Notas (`Stored XSS` con filtro blacklist evadible).
- `GET /api/quiz/{moduleId}` / `POST /api/quiz/submit` — Cuestionarios (`m1`, `m2`, `m3`).

---

## 🧪 Pruebas Automatizadas

```bash
./mvnw clean test
```
Suite de **11 pruebas** de seguridad (Red Team, Blue Team, Sandbox `storage/`, Read-Only H2 `CIBERLAB_RO`, filtro blacklist y aislamiento XSS por sesión, cuestionarios, `/h2-console` deshabilitada y `RateLimitFilter`).
