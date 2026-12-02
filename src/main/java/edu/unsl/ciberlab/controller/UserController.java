package edu.unsl.ciberlab.controller;

import edu.unsl.ciberlab.config.DatabaseInitializer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * MÓDULO 2 (DÍA 1 & DÍA 2): CWE-89 (SQL Injection)
 * - Día 1 (Parte 1): Auth Bypass booleano (' OR '1'='1) en /api/users/search.
 * - Día 2 (Parte 2): Extracción UNION-Based (tabla audit_secrets / esquemas) y Blind SQLi (/api/users/check).
 * - Aislamiento Multi-Estudiante: Los endpoints vulnerables usan el usuario Read-Only (CIBERLAB_RO)
 *   con queryTimeout de 2s, impidiendo DROP/DELETE/UPDATE/SHUTDOWN en la BD compartida.
 * - Blue Team: PreparedStatement y proyección mínima de columnas.
 */
@RestController
@RequestMapping("/api/users")
public class UserController {

    private static final Logger log = LoggerFactory.getLogger(UserController.class);
    private static final int MAX_INPUT_LEN = 250;
    private static final int QUERY_TIMEOUT_SECONDS = 2;

    private final DataSource dataSource;
    private final DatabaseInitializer databaseInitializer;

    public UserController(DataSource dataSource, DatabaseInitializer databaseInitializer) {
        this.dataSource = dataSource;
        this.databaseInitializer = databaseInitializer;
    }

    /**
     * Día 1 (Módulo 2 - Paso 1): Autenticación real de estudiantes (Auth Bypass CWE-89).
     */
    @PostMapping("/login")
    public ResponseEntity<Map<String, Object>> loginUser(@RequestBody Map<String, String> payload) {
        String username = payload.getOrDefault("username", "");
        String password = payload.getOrDefault("password", "");

        if (username.length() > MAX_INPUT_LEN || password.length() > MAX_INPUT_LEN) {
            return ResponseEntity.badRequest().body(Map.of(
                    "status", "INPUT_TOO_LONG",
                    "authenticated", false,
                    "message", "La entrada excede el límite de " + MAX_INPUT_LEN + " caracteres."
            ));
        }

        // >>> TODO Blue Team (Parche A - Login): Reemplazar concatenación + Statement por PreparedStatement con '?'
        String sqlVuln = "SELECT id, username, password, role FROM users WHERE username = '"
                + username + "' AND password = '" + password + "'";
        log.warn("[Purple Team - ALERTA CWE-89 LOGIN] Ejecutando login vulnerable (RO): {}", sqlVuln);

        Map<String, Object> response = new HashMap<>();
        response.put("mode", "VULNERABLE (CWE-89)");
        response.put("executedQuery", sqlVuln);

        try (Connection conn = databaseInitializer.getReadOnlyConnection();
             Statement stmt = conn.createStatement()) {
            stmt.setQueryTimeout(QUERY_TIMEOUT_SECONDS);
            try (ResultSet rs = stmt.executeQuery(sqlVuln)) {
        // <<< FIN Parche A (el bloque if (rs.next()) de abajo queda igual)
                boolean remediated = isParameterizedStatement(stmt, sqlVuln);
                response.put("mode", remediated ? "REMEDIATED (PreparedStatement)" : "VULNERABLE (CWE-89)");
                if (rs.next()) {
                    Object dbId = rs.getObject(1);
                    String dbUser = rs.getString(2);
                    String dbPass = rs.getString(3);
                    String dbRole = rs.getString(4);

                    boolean exactMatch = username.equals(dbUser) && password.equals(dbPass);
                    Map<String, Object> userDto = new HashMap<>();
                    userDto.put("id", dbId);
                    userDto.put("username", dbUser);
                    userDto.put("role", dbRole);

                    response.put("status", "SUCCESS");
                    response.put("authenticated", true);
                    response.put("bypassed", !exactMatch);
                    response.put("user", userDto);
                    if (!exactMatch) {
                        response.put("redTeamFlag", "FLAG{UNSL_SQLI_AUTH_BYPASS_2026}");
                        response.put("securityAnalysis", "Inseguro: La inyección SQL alteró el predicado WHERE y permitió autenticarse sin conocer la contraseña.");
                    } else {
                        response.put("securityAnalysis", remediated
                                ? "Acceso con credenciales válidas mediante consulta parametrizada."
                                : "Acceso con credenciales válidas en entorno vulnerable.");
                    }
                    return ResponseEntity.ok(response);
                }
            }

            response.put("status", "AUTH_FAILED");
            response.put("authenticated", false);
            response.put("message", "Credenciales inválidas.");
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(response);

        } catch (SQLException e) {
            log.warn("[Purple Team] Error SQL durante login vulnerable: {}", e.getMessage());
            response.put("status", "SQL_ERROR");
            response.put("authenticated", false);
            response.put("errorMessage", e.getMessage());
            response.put("securityAnalysis", "Error de sintaxis SQL o instrucción bloqueada por privilegios de solo lectura.");
            return ResponseEntity.badRequest().body(response);
        }
    }

    @GetMapping("/search")
    public ResponseEntity<Map<String, Object>> searchUsers(
            @RequestParam(name = "username", defaultValue = "") String username) {

        if (username.length() > MAX_INPUT_LEN) {
            return ResponseEntity.badRequest().body(Map.of(
                    "status", "INPUT_TOO_LONG",
                    "message", "La entrada excede el límite de " + MAX_INPUT_LEN + " caracteres."
            ));
        }

        Map<String, Object> response = new HashMap<>();
        // >>> TODO Blue Team (Parche B - Buscador): Usar PreparedStatement con '?' y proyectar solo id, username, role (sin password ni ssn)
        String sqlVulnerable = "SELECT id, username, password, role, ssn FROM users WHERE username = '" + username + "'";
        log.warn("[Purple Team - ALERTA CWE-89] Ejecutando consulta vulnerable (RO): {}", sqlVulnerable);

        List<Map<String, Object>> userList = new ArrayList<>();
        try (Connection conn = databaseInitializer.getReadOnlyConnection();
             Statement stmt = conn.createStatement()) {

            stmt.setQueryTimeout(QUERY_TIMEOUT_SECONDS);
            try (ResultSet rs = stmt.executeQuery(sqlVulnerable)) {
                while (rs.next()) {
                    Map<String, Object> user = new HashMap<>();
                    user.put("id", rs.getObject(1));
                    user.put("username", rs.getString(2));
                    user.put("password", rs.getString(3));
                    user.put("role", rs.getString(4));
                    user.put("ssn", rs.getString(5));
                    userList.add(user);
                }
            }
        // <<< FIN Parche B

            boolean remediated = isParameterizedStatement(stmt, sqlVulnerable);
            response.put("status", "SUCCESS");
            response.put("mode", remediated ? "REMEDIATED (PreparedStatement)" : "VULNERABLE (CWE-89)");
            response.put("securityAnalysis", remediated
                    ? "Seguro: Consulta parametrizada con PreparedStatement y proyección mínima de columnas."
                    : "Inseguro: Concatenación directa en Statement (ejecutado con usuario H2 de solo lectura para proteger el aula).");
            response.put("executedQuery", sqlVulnerable);
            response.put("rowCount", userList.size());
            response.put("users", userList);
            if (userList.size() > 1) {
                response.put("redTeamFlag", "FLAG{UNSL_SQLI_AUTH_BYPASS_2026}");
            }

            boolean extractedUnionSecret = userList.stream().anyMatch(u ->
                    String.valueOf(u.get("password")).contains("FLAG{UNSL_SQLI_UNION_EXTRACTION_2026}")
                    || String.valueOf(u.get("ssn")).contains("FLAG{UNSL_SQLI_UNION_EXTRACTION_2026}")
                    || String.valueOf(u.get("username")).contains("FLAG{UNSL_SQLI_UNION_EXTRACTION_2026}"));
            if (extractedUnionSecret) {
                response.put("unionFlag", "FLAG{UNSL_SQLI_UNION_EXTRACTION_2026}");
            }

            return ResponseEntity.ok(response);

        } catch (SQLException e) {
            log.warn("[Purple Team] Error SQL durante ejecución vulnerable: {}", e.getMessage());
            response.put("status", "SQL_ERROR");
            response.put("mode", "VULNERABLE (CWE-89)");
            response.put("executedQuery", sqlVulnerable);
            response.put("errorMessage", e.getMessage());
            response.put("securityAnalysis", "El motor SQL rechazó la consulta (error de sintaxis, columnas distintas en UNION, o comando bloqueado por privilegios de solo lectura).");
            return ResponseEntity.badRequest().body(response);
        }
    }

    /**
     * Día 2 (Módulo 1): Endpoint para practicar Blind SQL Injection (Boolean-Based).
     * Solo retorna true/false indicando si existe coincidencia, sin volcar filas.
     */
    @GetMapping("/check")
    public ResponseEntity<Map<String, Object>> checkUserExists(
            @RequestParam(name = "username", defaultValue = "") String username) {

        if (username.length() > MAX_INPUT_LEN) {
            return ResponseEntity.badRequest().body(Map.of(
                    "status", "INPUT_TOO_LONG",
                    "message", "La entrada excede el límite de " + MAX_INPUT_LEN + " caracteres."
            ));
        }

        // >>> TODO Blue Team (Parche C - Verificador): Reemplazar concatenación + Statement por PreparedStatement con '?'
        String sqlVuln = "SELECT COUNT(*) FROM users WHERE username = '" + username + "'";
        Map<String, Object> resp = new HashMap<>();
        try (Connection conn = databaseInitializer.getReadOnlyConnection();
             Statement stmt = conn.createStatement()) {
            stmt.setQueryTimeout(QUERY_TIMEOUT_SECONDS);
            try (ResultSet rs = stmt.executeQuery(sqlVuln)) {
        // <<< FIN Parche C
                boolean remediated = isParameterizedStatement(stmt, sqlVuln);
                rs.next();
                int count = rs.getInt(1);
                boolean exists = count > 0;
                resp.put("status", "SUCCESS");
                resp.put("mode", remediated ? "REMEDIATED (PreparedStatement)" : "VULNERABLE (Blind SQLi)");
                resp.put("exists", exists);
                resp.put("executedQuery", sqlVuln);
                if (!remediated && exists && username.contains("'")) {
                    resp.put("blindHint", "La condición booleana inyectada evaluó TRUE.");
                }
                return ResponseEntity.ok(resp);
            }
        } catch (SQLException e) {
            resp.put("status", "SQL_ERROR");
            resp.put("mode", "VULNERABLE (Blind SQLi)");
            resp.put("exists", false);
            resp.put("errorMessage", e.getMessage());
            return ResponseEntity.badRequest().body(resp);
        }
    }

    private boolean isParameterizedStatement(Statement stmt, String sql) {
        return stmt instanceof PreparedStatement && sql != null && sql.contains("?") && !sql.contains("'");
    }
}
