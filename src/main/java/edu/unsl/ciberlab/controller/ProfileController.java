package edu.unsl.ciberlab.controller;

import org.owasp.encoder.Encode;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;

import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.*;

/**
 * MÓDULO 3 (DÍA 2): CWE-79 (Cross-Site Scripting - Reflected & Stored)
 * - XSS Reflejado (/api/profile/greet): Demuestra ejecución en el DOM y exposición de sesión simulada.
 * - XSS Almacenado (/api/profile/notes): Persiste en H2 aislado por sesión de estudiante (X-Lab-Session)
 *   para evitar contaminación cruzada entre compañeros en la Sala de Máquinas.
 * - Blue Team: OWASP Java Encoder (Encode.forHtml) + cabeceras Content-Security-Policy (CSP).
 */
@RestController
@RequestMapping("/api/profile")
public class ProfileController {

    private static final Logger log = LoggerFactory.getLogger(ProfileController.class);
    private static final int MAX_NOTES_PER_SESSION = 20;
    private static final int MAX_NOTE_LENGTH = 500;

    private final JdbcTemplate jdbcTemplate;

    public ProfileController(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    @GetMapping(value = "/greet", produces = MediaType.TEXT_HTML_VALUE)
    public ResponseEntity<String> greetUser(
            @RequestParam(name = "name", defaultValue = "Invitado") String name) {

        log.warn("[Purple Team - ALERTA CWE-79] Reflejando entrada cruda sin sanitizar: {}", name);

        String htmlVulnerable = """
            <!DOCTYPE html>
            <html lang="es">
            <head>
                <meta charset="UTF-8">
                <title>Portal Universitario - Saludo de Perfil</title>
                <style>
                    body { font-family: system-ui, sans-serif; padding: 1.25rem; background: #fff; color: #111; margin: 0; }
                    .card { border: 1px solid #e5e7eb; border-radius: 8px; padding: 1.15rem; max-width: 620px; box-shadow: 0 1px 3px rgba(0,0,0,0.08); }
                    .badge-vuln { background: #fee2e2; color: #991b1b; padding: 4px 8px; border-radius: 4px; font-weight: bold; font-size: 0.78rem; }
                    .badge-safe { background: #dcfce7; color: #166534; padding: 4px 8px; border-radius: 4px; font-weight: bold; font-size: 0.78rem; }
                    .telemetry { margin-top: 0.85rem; font-family: monospace; font-size: 0.8rem; background: #f3f4f6; padding: 0.7rem; border-radius: 4px; }
                    .session-box { margin-top: 0.75rem; font-family: monospace; font-size: 0.78rem; background: #fffbeb; border: 1px solid #fde68a; color: #92400e; padding: 0.55rem 0.7rem; border-radius: 4px; }
                </style>
                <script>
                    // Sesión simulada accesible al DOM (sin HttpOnly) para demostrar impacto de XSS
                    window.__SIU_DEMO_SESSION__ = "SIU_SID=UNSL-2026-DEMO-TOKEN";
                </script>
            </head>
            <body>
                <div class="card">
                    <span class="badge-vuln">ESTADO: MODO VULNERABLE (CWE-79)</span>
                    <h2 style="margin: 10px 0 6px;">¡Bienvenido/a a la plataforma, %s!</h2>
                    <p style="margin: 0;">Tu sesión de entrenamiento Purple Team está actualmente activa.</p>
                    <div class="session-box">
                        Token de sesión activo en contexto JS (sin HttpOnly): <strong>SIU_SID=UNSL-2026-DEMO-TOKEN</strong>
                    </div>
                    <div class="telemetry">
                        <strong>Telemetría HTTP Servidor:</strong><br>
                        Entrada recibida: %s<br>
                        Cabecera Content-Security-Policy: [NO ESTABLECIDA]<br>
                        Escape contextual: NINGUNO
                    </div>
                </div>
            </body>
            </html>
            """.formatted(name, name); // >>> TODO Blue Team (Parche A - XSS Reflejado): Aplicar Encode.forHtml(name) en ambos argumentos de .formatted(...)

        // >>> TODO Blue Team (Parche A - Cabeceras): Agregar Content-Security-Policy y X-Content-Type-Options: nosniff
        HttpHeaders headers = new HttpHeaders();
        boolean hasCsp = headers.containsKey("Content-Security-Policy");
        boolean htmlEscaped = (name.contains("<") || name.contains(">")) && !htmlVulnerable.contains(name);
        headers.set("X-PurpleTeam-Mode", (hasCsp || htmlEscaped) ? "REMEDIATED (CWE-79)" : "VULNERABLE (CWE-79)");
        headers.set("X-PurpleTeam-Sanitization", htmlEscaped ? "OWASP_ENCODE_HTML" : "NONE");
        headers.set("X-PurpleTeam-CSP", hasCsp ? "PRESENT" : "ABSENT");
        if (containsXssPayload(name) && htmlVulnerable.contains(name)) {
            headers.set("X-PurpleTeam-Red-Flag", "FLAG{UNSL_XSS_DOM_INJECTION_ALERT_2026}");
        }

        if (hasCsp) {
            htmlVulnerable = htmlVulnerable
                    .replace("Cabecera Content-Security-Policy: [NO ESTABLECIDA]", "Cabecera Content-Security-Policy: ESTABLECIDA")
                    .replace("ESTADO: MODO VULNERABLE (CWE-79)", "ESTADO: MODO REMEDIADO (CWE-79)")
                    .replace("class=\"badge-vuln\"", "class=\"badge-safe\"");
        }
        if (htmlEscaped) {
            htmlVulnerable = htmlVulnerable
                    .replace("Escape contextual: NINGUNO", "Escape contextual: OWASP Encoder (Encode.forHtml)");
        }

        return ResponseEntity.ok()
                .headers(headers)
                .body(htmlVulnerable);
    }

    /**
     * Lista las notas almacenadas en servidor para la sesión actual del estudiante.
     */
    @GetMapping("/notes")
    public ResponseEntity<Map<String, Object>> listNotes(
            @RequestHeader(value = "X-Lab-Session", required = false, defaultValue = "default") String sessionId) {

        String cleanSession = normalizeSessionId(sessionId);
        List<Map<String, Object>> notes = jdbcTemplate.query(
                "SELECT id, author, content, created_at FROM profile_notes WHERE session_id = ? ORDER BY id ASC",
                (rs, rowNum) -> {
                    Map<String, Object> row = new LinkedHashMap<>();
                    row.put("id", rs.getInt("id"));
                    row.put("author", rs.getString("author"));
                    row.put("content", rs.getString("content"));
                    row.put("created_at", rs.getString("created_at"));
                    return row;
                },
                cleanSession
        );

        return ResponseEntity.ok(Map.of(
                "sessionId", cleanSession,
                "notes", notes,
                "total", notes.size()
        ));
    }

    /**
     * Guarda una observación en la base de datos H2 (XSS Almacenado aislado por sesión).
     */
    @PostMapping("/notes")
    public ResponseEntity<Map<String, Object>> createNote(
            @RequestHeader(value = "X-Lab-Session", required = false, defaultValue = "default") String sessionId,
            @RequestBody Map<String, String> payload) {

        String cleanSession = normalizeSessionId(sessionId);
        String rawContent = payload.getOrDefault("content", "").trim();
        String author = payload.getOrDefault("author", "Alumno UNSL").trim();

        if (rawContent.isEmpty()) {
            return ResponseEntity.badRequest().body(Map.of("error", "El contenido de la observación no puede estar vacío."));
        }
        if (rawContent.length() > MAX_NOTE_LENGTH) {
            rawContent = rawContent.substring(0, MAX_NOTE_LENGTH);
        }
        String cleanAuthor = Encode.forHtml(author.length() > 50 ? author.substring(0, 50) : author);

        Integer currentCount = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM profile_notes WHERE session_id = ?",
                Integer.class,
                cleanSession
        );
        if (currentCount != null && currentCount >= MAX_NOTES_PER_SESSION) {
            jdbcTemplate.update(
                    "DELETE FROM profile_notes WHERE id = (SELECT MIN(id) FROM profile_notes WHERE session_id = ?)",
                    cleanSession
            );
        }

        // >>> TODO Blue Team (Parche B - XSS Almacenado): Reemplazar naiveBlacklistFilter(rawContent) por Encode.forHtml(rawContent)
        // Filtro de lista negra INTENCIONALMENTE INSUFICIENTE: bloquea <script, <img y onerror,
        // pero deja pasar otras etiquetas con manejadores de eventos (ej. <svg onload=...> o <details open ontoggle=...>).
        String storedContent = naiveBlacklistFilter(rawContent);
        boolean wasFilteredByBlacklist = storedContent.contains("[filtrado]");
        String nowTime = LocalTime.now().format(DateTimeFormatter.ofPattern("HH:mm:ss"));

        jdbcTemplate.update(
                "INSERT INTO profile_notes (session_id, author, content, created_at) VALUES (?, ?, ?, ?)",
                cleanSession, cleanAuthor, storedContent, nowTime
        );

        Map<String, Object> response = new LinkedHashMap<>();
        response.put("saved", true);
        boolean properlySanitized = !wasFilteredByBlacklist
                && !storedContent.equals(rawContent)
                && !storedContent.contains("<")
                && !storedContent.contains(">");
        response.put("mode", properlySanitized
                ? "REMEDIATED (Sanitized)"
                : (wasFilteredByBlacklist ? "VULNERABLE (Naive Blacklist)" : "VULNERABLE (Raw Stored)"));
        response.put("filtered", wasFilteredByBlacklist);
        response.put("storedContent", storedContent);

        if (!properlySanitized && containsXssPayload(storedContent)) {
            response.put("redTeamFlag", "FLAG{UNSL_STORED_XSS_PERSISTENT_2026}");
        }

        return ResponseEntity.ok(response);
    }

    @DeleteMapping("/notes")
    public ResponseEntity<Map<String, Object>> clearNotes(
            @RequestHeader(value = "X-Lab-Session", required = false, defaultValue = "default") String sessionId) {

        String cleanSession = normalizeSessionId(sessionId);
        int deleted = jdbcTemplate.update("DELETE FROM profile_notes WHERE session_id = ?", cleanSession);
        return ResponseEntity.ok(Map.of("cleared", true, "deletedCount", deleted));
    }

    private String naiveBlacklistFilter(String input) {
        return input
                .replaceAll("(?i)<script", "[filtrado]")
                .replaceAll("(?i)<img", "[filtrado]")
                .replaceAll("(?i)onerror", "[filtrado]");
    }

    private boolean containsXssPayload(String input) {
        if (input == null) return false;
        String lower = input.toLowerCase();
        return lower.contains("<script")
                || lower.contains("onerror")
                || lower.contains("onload")
                || lower.contains("ontoggle")
                || lower.contains("onfocus")
                || lower.contains("<svg")
                || lower.contains("<img");
    }

    private String normalizeSessionId(String raw) {
        if (raw == null || raw.isBlank()) return "default";
        String clean = raw.trim().replaceAll("[^a-zA-Z0-9_-]", "");
        if (clean.isEmpty()) return "default";
        return clean.length() > 64 ? clean.substring(0, 64) : clean;
    }
}
