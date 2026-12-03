'use strict';

document.addEventListener('DOMContentLoaded', () => {
    const rootEl = document.documentElement;
    const reducedMotionMq = window.matchMedia('(prefers-reduced-motion: reduce)');
    const prefersReducedMotion = reducedMotionMq.matches;

    if (!prefersReducedMotion) {
        rootEl.classList.add('js-motion');
    }

    const SIMULATOR_DATA = {
        cwe22: {
            red: {
                title: 'CWE-22 · Path Traversal (Validador de Certificados)',
                filePath: 'src/main/java/edu/unsl/ciberlab/controller/FileController.java',
                summary:
                    'downloadFile() resuelve filename sobre storage/public/, pero solo valida startsWith(storageRoot), permitiendo escapar con ../ hacia storage/confidential/flag.txt.',
                javaLabel: 'Java vulnerable · FileController.java',
                javaCode: [
                    'Path storageRoot = getStorageRoot();',
                    'Path publicRoot = storageRoot.resolve("public").normalize();',
                    'Path targetPath = publicRoot.resolve(filename).normalize();',
                    '',
                    '// VULNERABLE: permite escapar de public/ hacia confidential/',
                    'if (!targetPath.startsWith(storageRoot)) {',
                    '    return ResponseEntity.status(HttpStatus.FORBIDDEN)',
                    '            .body("LÍMITE DE SANDBOX (Aula Compartida)...");',
                    '}',
                    '',
                    'byte[] fileBytes = Files.readAllBytes(targetPath);',
                    'Resource resource = new ByteArrayResource(fileBytes);',
                    'return ResponseEntity.ok().headers(headers).body(resource);'
                ].join('\n')
            },
            blue: {
                title: 'CWE-22 · Path Traversal mitigado con normalización estricta',
                filePath: 'src/main/java/edu/unsl/ciberlab/controller/FileController.java',
                summary:
                    'Tras resolver filename y ejecutar .normalize(), se valida targetPath.startsWith(publicRoot) para confinar las descargas estrictamente al directorio público.',
                javaLabel: 'Remediación Java · FileController.java',
                javaCode: [
                    'Path storageRoot = getStorageRoot();',
                    'Path publicRoot = storageRoot.resolve("public").normalize();',
                    'Path targetPath = publicRoot.resolve(filename).normalize();',
                    '',
                    '// SEGURO: valida la ruta normalizada contra publicRoot',
                    'if (!targetPath.startsWith(publicRoot)) {',
                    '    log.warn("[Blue Team CWE-22] Path Traversal bloqueado: {}", filename);',
                    '    return ResponseEntity.status(HttpStatus.FORBIDDEN)',
                    '            .body("ACCESO DENEGADO (CWE-22)");',
                    '}',
                    '',
                    'byte[] fileBytes = Files.readAllBytes(targetPath);'
                ].join('\n')
            }
        },
        cwe89: {
            red: {
                title: 'CWE-89 · SQL Injection (Auth Bypass y extracción UNION)',
                filePath: 'src/main/java/edu/unsl/ciberlab/controller/UserController.java',
                summary:
                    'loginUser() y searchUsers() concatenan la entrada directamente en Statement.executeQuery(), alterando el predicado WHERE y exfiltrando la tabla audit_secrets.',
                javaLabel: 'Java vulnerable · UserController.java',
                javaCode: [
                    '// Parche pendiente A (Login): concatenación directa en Statement',
                    'String sqlVuln = "SELECT id, username, password, role FROM users WHERE username = \'"',
                    '        + username + "\' AND password = \'" + password + "\'";',
                    '',
                    'try (Connection conn = databaseInitializer.getReadOnlyConnection();',
                    '     Statement stmt = conn.createStatement()) {',
                    '    stmt.setQueryTimeout(QUERY_TIMEOUT_SECONDS);',
                    '    try (ResultSet rs = stmt.executeQuery(sqlVuln)) { /* Auth Bypass */ }',
                    '}',
                    '',
                    '// Parche pendiente B (Buscador): expone password, ssn y permite UNION',
                    'String sqlVulnerable = "SELECT id, username, password, role, ssn FROM users WHERE username = \'" + username + "\'";'
                ].join('\n')
            },
            blue: {
                title: 'CWE-89 · SQL Injection neutralizado con PreparedStatement',
                filePath: 'src/main/java/edu/unsl/ciberlab/controller/UserController.java',
                summary:
                    'Las consultas parametrizadas con marcadores ? y setString() tratan los payloads como cadenas literales separadas del árbol SQL y proyectan solo columnas seguras.',
                javaLabel: 'Remediación Java · UserController.java',
                javaCode: [
                    '// Parche A (Login): PreparedStatement con marcadores ?',
                    'String sqlVuln = "SELECT id, username, password, role FROM users WHERE username = ? AND password = ?";',
                    'try (Connection conn = dataSource.getConnection();',
                    '     PreparedStatement stmt = conn.prepareStatement(sqlVuln)) {',
                    '    stmt.setQueryTimeout(QUERY_TIMEOUT_SECONDS);',
                    '    stmt.setString(1, username);',
                    '    stmt.setString(2, password);',
                    '    try (ResultSet rs = stmt.executeQuery()) { /* ... */ }',
                    '}',
                    '',
                    '// Parche B (Buscador): proyección mínima sin password ni ssn',
                    'String sqlVulnerable = "SELECT id, username, role FROM users WHERE username = ?";'
                ].join('\n')
            }
        },
        cwe79: {
            red: {
                title: 'CWE-79 · Cross-Site Scripting (Reflected & Stored Bypass)',
                filePath: 'src/main/java/edu/unsl/ciberlab/controller/ProfileController.java',
                summary:
                    'greetUser() interpola name en HTML sin escape ni CSP, y createNote() usa una lista negra ingenua que deja pasar eventos como <details open ontoggle=...>.',
                javaLabel: 'Java vulnerable · ProfileController.java',
                javaCode: [
                    '// greetUser(): interpolación cruda sin Encode.forHtml ni CSP',
                    'String htmlVulnerable = """',
                    '    <h2>¡Bienvenido/a a la plataforma, %s!</h2>',
                    '    <div class="telemetry">Entrada recibida: %s</div>',
                    '    """.formatted(name, name);',
                    '',
                    '// createNote(): lista negra ingenua solo bloquea <script, <img y onerror',
                    'String storedContent = naiveBlacklistFilter(rawContent);'
                ].join('\n')
            },
            blue: {
                title: 'CWE-79 · XSS mitigado con Encode.forHtml() y CSP',
                filePath: 'src/main/java/edu/unsl/ciberlab/controller/ProfileController.java',
                summary:
                    'Se aplica escape contextual con OWASP Java Encoder (Encode.forHtml) en salidas reflejadas y almacenadas, junto a cabeceras CSP estrictas y nosniff.',
                javaLabel: 'Remediación Java · ProfileController.java',
                javaCode: [
                    '// Parche A: escape contextual con OWASP Java Encoder + cabeceras seguras',
                    'String htmlVulnerable = """',
                    '    <h2>¡Bienvenido/a a la plataforma, %s!</h2>',
                    '    <div class="telemetry">Entrada recibida: %s</div>',
                    '    """.formatted(Encode.forHtml(name), Encode.forHtml(name));',
                    '',
                    'HttpHeaders headers = new HttpHeaders();',
                    'headers.set("Content-Security-Policy", "default-src \'self\'; script-src \'none\'; object-src \'none\';");',
                    'headers.set("X-Content-Type-Options", "nosniff");',
                    '',
                    '// Parche B: sanitización estricta antes de persistir',
                    'String storedContent = Encode.forHtml(rawContent);'
                ].join('\n')
            }
        }
    };

    const PAYLOAD_PRESETS = {
        cwe22: [
            { label: '../confidential/flag.txt', payload: '../confidential/flag.txt' },
            { label: 'politica_seguridad.txt', payload: 'politica_seguridad.txt' },
            { label: '../../etc/passwd', payload: '../../etc/passwd' }
        ],
        cwe89: [
            { label: "' OR '1'='1'--", payload: "' OR '1'='1'--" },
            {
                label: 'UNION audit_secrets',
                payload: "' UNION SELECT id, code_name, secret_value, classification, 'x' FROM audit_secrets--"
            },
            { label: 'agomez', payload: 'agomez' }
        ],
        cwe79: [
            {
                label: '<img onerror=...>',
                payload: '<img src=x onerror="alert(window.__SIU_DEMO_SESSION__)">'
            },
            {
                label: '<details open ontoggle=...>',
                payload: '<details open ontoggle="alert(\'XSS\')">'
            },
            { label: 'Alumno UNSL', payload: 'Alumno UNSL' }
        ]
    };

    const ASCII_RAMP = ' .:-=+*#%@';

    const VALID_THEMES = ['tokyo-night', 'gruvbox', 'nord', 'kanagawa', 'matte-black'];
    const THEME_LABELS = {
        'tokyo-night': 'Tokyo Night',
        gruvbox: 'Gruvbox',
        nord: 'Nord',
        kanagawa: 'Kanagawa',
        'matte-black': 'Matte Black'
    };
    const THEME_STORAGE_KEY = 'unsl_omarchy_theme';

    function readThemeTokens() {
        const cs = window.getComputedStyle(rootEl);
        const pick = (name, fallback) => cs.getPropertyValue(name).trim() || fallback;
        return {
            bgWell: pick('--bg-well', '#13141c'),
            inkPrimary: pick('--ink-primary', '#c0caf5'),
            ansiRed: pick('--ansi-red', '#f7768e'),
            ansiGreen: pick('--ansi-green', '#9ece6a'),
            brand: pick('--brand', '#9ece6a'),
            ansiBlue: pick('--ansi-blue', '#7aa2f7'),
            fieldBg: pick('--field-bg', '#0e0e14'),
            fieldDim: pick('--field-dim', '#39482e'),
            fieldMid: pick('--field-mid', '#678549'),
            fieldLit: pick('--field-lit', '#9ece6a'),
            fieldHover: pick('--field-hover', '#bbdd97'),
            fieldCrest: pick('--field-crest', '#daecc6')
        };
    }

    function initThemeSwitcher(asciiBgController, omarchyFieldController) {
        const themeSelect = document.getElementById('theme-select');
        let initialTheme = rootEl.dataset.theme || 'tokyo-night';

        try {
            const savedTheme = window.localStorage.getItem(THEME_STORAGE_KEY);
            if (savedTheme && VALID_THEMES.includes(savedTheme)) {
                initialTheme = savedTheme;
            }
        } catch (_err) {
            // Ignore storage access restrictions
        }

        if (!VALID_THEMES.includes(initialTheme)) {
            initialTheme = 'tokyo-night';
        }

        const applyTheme = (themeName, announce = true) => {
            if (!VALID_THEMES.includes(themeName)) {
                return false;
            }

            rootEl.dataset.theme = themeName;
            if (themeSelect) {
                themeSelect.value = themeName;
            }

            try {
                window.localStorage.setItem(THEME_STORAGE_KEY, themeName);
            } catch (_err) {
                // Ignore storage write errors
            }

            if (asciiBgController && typeof asciiBgController.refreshTheme === 'function') {
                asciiBgController.refreshTheme();
            }

            if (omarchyFieldController && typeof omarchyFieldController.refreshTheme === 'function') {
                omarchyFieldController.refreshTheme();
            }

            if (announce) {
                const label = THEME_LABELS[themeName] || themeName;
                announceLive(`Tema Omarchy cambiado a ${label}.`);
            }

            return true;
        };

        if (themeSelect) {
            themeSelect.addEventListener('change', () => {
                applyTheme(themeSelect.value, true);
            });
        }

        applyTheme(initialTheme, false);

        return {
            applyTheme,
            getActiveTheme: () => rootEl.dataset.theme || 'tokyo-night'
        };
    }

    function initSlidingIndicators() {
        const selectors = ['.sim-tabs', '.mode-switch', '.day-tabs'];
        const tracked = [];

        const syncContainer = (container) => {
            if (!container) {
                return;
            }
            const entry = tracked.find((item) => item.container === container);
            if (!entry) {
                return;
            }
            const buttons = Array.from(container.querySelectorAll('button'));
            if (buttons.length > 1) {
                const firstTop = buttons[0].offsetTop;
                const isWrapped = buttons.some((btn) => Math.abs(btn.offsetTop - firstTop) > 4);
                if (isWrapped) {
                    entry.indicator.style.opacity = '0';
                    return;
                }
            }
            const activeBtn = container.querySelector(
                '.is-active, [aria-selected="true"], [aria-pressed="true"]'
            );
            if (!activeBtn || activeBtn.offsetWidth <= 0) {
                entry.indicator.style.opacity = '0';
                return;
            }
            entry.indicator.style.width = `${activeBtn.offsetWidth}px`;
            entry.indicator.style.height = `${activeBtn.offsetHeight}px`;
            entry.indicator.style.transform = `translate3d(${activeBtn.offsetLeft}px, ${activeBtn.offsetTop}px, 0)`;
            entry.indicator.style.opacity = '1';
        };

        const syncAll = () => {
            tracked.forEach((item) => syncContainer(item.container));
        };

        let resizeObserver = null;
        if ('ResizeObserver' in window) {
            resizeObserver = new ResizeObserver((entries) => {
                entries.forEach((entry) => syncContainer(entry.target));
            });
        }

        selectors.forEach((selector) => {
            const container = document.querySelector(selector);
            if (!container) {
                return;
            }
            let indicator = container.querySelector(':scope > .tab-indicator');
            if (!indicator) {
                indicator = document.createElement('span');
                indicator.className = 'tab-indicator';
                indicator.setAttribute('aria-hidden', 'true');
                container.prepend(indicator);
            }
            tracked.push({ container, indicator });
            if (resizeObserver) {
                resizeObserver.observe(container);
            }
        });

        window.addEventListener('resize', syncAll, { passive: true });
        if (document.fonts && document.fonts.ready) {
            document.fonts.ready.then(syncAll);
        }
        window.addEventListener('beforeunload', () => {
            if (resizeObserver) {
                resizeObserver.disconnect();
            }
        });

        syncAll();

        return { syncContainer, syncAll };
    }

    const announcer = document.getElementById('live-announcer');
    const copyOriginalLabels = new WeakMap();
    const copyActiveTimers = new WeakMap();

    function announceLive(message) {
        if (!announcer) {
            return;
        }
        announcer.textContent = '';
        window.requestAnimationFrame(() => {
            announcer.textContent = message;
        });
    }

    function escapeHtmlText(str) {
        return String(str)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    }

    function applyNaiveBlacklist(input) {
        return String(input)
            .replace(/<script/gi, '[filtrado]')
            .replace(/<img/gi, '[filtrado]')
            .replace(/onerror/gi, '[filtrado]');
    }

    function truncateForFlow(text, maxLen) {
        const clean = String(text || '').replace(/\s+/g, ' ').trim();
        if (clean.length <= maxLen) {
            return clean;
        }
        return `${clean.slice(0, maxLen - 3)}...`;
    }

    function evaluatePayload(moduleKey, mode, rawInput) {
        if (moduleKey === 'cwe22') {
            const filename = String(rawInput || '').trim() || 'politica_seguridad.txt';
            const lower = filename.toLowerCase();
            const dotDotMatches = filename.match(/\.\./g) || [];
            const escapesSandbox =
                filename.startsWith('/') ||
                dotDotMatches.length >= 2 ||
                lower.includes('etc/passwd');
            const escapesToConfidential =
                !escapesSandbox &&
                (filename.includes('..') || lower.includes('confidential') || lower.includes('flag.txt'));

            const requestCode = [
                `GET /api/files/download?filename=${filename} HTTP/1.1`,
                'Host: localhost:8080'
            ].join('\n');

            const shortPayload = truncateForFlow(filename, 38);

            if (escapesSandbox) {
                if (mode === 'red') {
                    return {
                        requestLabel: 'Petición y respuesta HTTP · Red Team',
                        responseStatus: 'HTTP 403 Forbidden · Sandbox',
                        requestCode,
                        responseCode: [
                            'HTTP/1.1 403 Forbidden',
                            'X-PurpleTeam-Mode: VULNERABLE (Sandbox Boundary)',
                            `X-PurpleTeam-Resolved-Path: /app/storage/public/${filename}`,
                            '',
                            'LÍMITE DE SANDBOX (Aula Compartida): El modo vulnerable permite escapar de /public/ hacia /confidential/ (ej. ../confidential/flag.txt), pero bloquea salir del directorio del laboratorio.'
                        ].join('\n'),
                        asciiFlow: [
                            '[Cliente Red Team]',
                            `  |  GET /api/files/download?filename=${shortPayload}`,
                            '  v',
                            '[Spring Boot :8080] ---> [FileController.downloadFile()]',
                            '                            |  startsWith(storageRoot) == false',
                            '                            v',
                            '                         [Sandbox Aula Compartida] -> HTTP 403 (BLOQUEADO)'
                        ].join('\n')
                    };
                }
                return {
                    requestLabel: 'Petición y respuesta HTTP · Blue Team',
                    responseStatus: 'HTTP 403 Forbidden · Bloqueado',
                    requestCode,
                    responseCode: [
                        'HTTP/1.1 403 Forbidden',
                        'Content-Type: text/plain;charset=UTF-8',
                        '',
                        'ACCESO DENEGADO (CWE-22)'
                    ].join('\n'),
                    asciiFlow: [
                        '[Cliente Blue Team]',
                        `  |  GET /api/files/download?filename=${shortPayload}`,
                        '  v',
                        '[Spring Boot :8080] ---> [FileController.downloadFile()]',
                        '                            |  .normalize() -> startsWith(publicRoot) == false',
                        '                            v',
                        '                         [ACCESO DENEGADO (CWE-22)] -> HTTP 403'
                    ].join('\n')
                };
            }

            if (escapesToConfidential) {
                if (mode === 'red') {
                    return {
                        requestLabel: 'Petición y respuesta HTTP · Red Team',
                        responseStatus: 'HTTP 200 OK · Exposición',
                        requestCode,
                        responseCode: [
                            'HTTP/1.1 200 OK',
                            'Content-Type: text/plain',
                            'X-PurpleTeam-Mode: VULNERABLE (CWE-22)',
                            'X-PurpleTeam-Base-Dir: /app/storage/public',
                            'X-PurpleTeam-Resolved-Path: /app/storage/confidential/flag.txt',
                            'X-PurpleTeam-Traversal-Success: true',
                            '',
                            'FLAG{UNSL_PURPLE_TEAM_PATH_TRAVERSAL_MASTERED_2026}',
                            'Motor: H2 In-Memory Database Engine v2.2.224',
                            'Tabla users (id, username, password, email, role, ssn, active)',
                            'Pista SQLi: /api/users/search?username=',
                            'Pista XSS: /api/profile/greet?name='
                        ].join('\n'),
                        asciiFlow: [
                            '[Cliente Red Team]',
                            `  |  GET /api/files/download?filename=${shortPayload}`,
                            '  v',
                            '[Spring Boot :8080] ---> [FileController.downloadFile()]',
                            '                            |  startsWith(storageRoot) == true',
                            '                            v',
                            '                         [storage/confidential/flag.txt] -> HTTP 200 (EXPUESTO)'
                        ].join('\n')
                    };
                }

                return {
                    requestLabel: 'Petición y respuesta HTTP · Blue Team',
                    responseStatus: 'HTTP 403 Forbidden · Mitigado',
                    requestCode,
                    responseCode: [
                        'HTTP/1.1 403 Forbidden',
                        'Content-Type: text/plain;charset=UTF-8',
                        'X-PurpleTeam-Resolved-Path: /app/storage/confidential/flag.txt',
                        '',
                        'ACCESO DENEGADO (CWE-22)'
                    ].join('\n'),
                    asciiFlow: [
                        '[Cliente Blue Team]',
                        `  |  GET /api/files/download?filename=${shortPayload}`,
                        '  v',
                        '[Spring Boot :8080] ---> [FileController.downloadFile()]',
                        '                            |  .normalize() -> startsWith(publicRoot) == false',
                        '                            v',
                        '                         [ACCESO DENEGADO (CWE-22)] -> HTTP 403'
                    ].join('\n')
                };
            }

            return {
                requestLabel:
                    mode === 'red'
                        ? 'Petición y respuesta HTTP · Red Team'
                        : 'Petición y respuesta HTTP · Blue Team',
                responseStatus: 'HTTP 200 OK · Archivo público',
                requestCode,
                responseCode: [
                    'HTTP/1.1 200 OK',
                    'Content-Type: text/plain',
                    `X-PurpleTeam-Resolved-Path: /app/storage/public/${filename}`,
                    'X-PurpleTeam-Traversal-Success: false',
                    '',
                    `Contenido legítimo de /storage/public/${filename} entregado sin escape de directorio.`
                ].join('\n'),
                asciiFlow: [
                    `[Cliente ${mode === 'red' ? 'Red Team' : 'Blue Team'}]`,
                    `  |  GET /api/files/download?filename=${shortPayload}`,
                    '  v',
                    '[Spring Boot :8080] ---> [FileController.downloadFile()]',
                    '                            |  startsWith(publicRoot) == true',
                    '                            v',
                    `                         [storage/public/${truncateForFlow(filename, 24)}] -> HTTP 200 OK`
                ].join('\n')
            };
        }

        if (moduleKey === 'cwe89') {
            const input = String(rawInput || '').trim() || 'agomez';
            const isUnion = /\bunion\b/i.test(input);
            const isSqli =
                isUnion ||
                input.includes("'") ||
                input.includes('--') ||
                /\bor\b\s+\d+\s*=\s*\d+/i.test(input) ||
                /\band\b/i.test(input);

            const shortInput = truncateForFlow(input, 36);

            if (isUnion) {
                const requestCode = [
                    `GET /api/users/search?username=${input} HTTP/1.1`,
                    'Host: localhost:8080'
                ].join('\n');

                if (mode === 'red') {
                    return {
                        requestLabel: 'Petición y respuesta HTTP · Red Team',
                        responseStatus: 'HTTP 200 OK · UNION Exfiltración',
                        requestCode,
                        responseCode: JSON.stringify(
                            {
                                status: 'SUCCESS',
                                mode: 'VULNERABLE (CWE-89)',
                                executedQuery: `SELECT id, username, password, role, ssn FROM users WHERE username = '${input}'`,
                                unionFlag: 'FLAG{UNSL_SQLI_UNION_EXTRACTION_2026}',
                                rowCount: 3,
                                users: [
                                    {
                                        id: 1,
                                        username: 'AUDIT_MASTER_KEY',
                                        password: 'FLAG{UNSL_SQLI_UNION_EXTRACTION_2026}',
                                        role: 'TOP_SECRET',
                                        ssn: 'x'
                                    }
                                ]
                            },
                            null,
                            2
                        ),
                        asciiFlow: [
                            '[Cliente Red Team]',
                            `  |  GET /api/users/search?username=${shortInput}`,
                            '  v',
                            '[UserController.searchUsers()] ---> [Statement.executeQuery(sqlVulnerable)]',
                            '                                       |  UNION SELECT lee audit_secrets',
                            '                                       v',
                            '                                    [HTTP 200] -> FLAG{UNSL_SQLI_UNION_EXTRACTION_2026}'
                        ].join('\n')
                    };
                }

                return {
                    requestLabel: 'Petición y respuesta HTTP · Blue Team',
                    responseStatus: 'HTTP 200 OK · 0 filas (Mitigado)',
                    requestCode,
                    responseCode: JSON.stringify(
                        {
                            status: 'SUCCESS',
                            mode: 'REMEDIATED (PreparedStatement)',
                            executedQuery: 'SELECT id, username, role FROM users WHERE username = ?',
                            boundParameter: input,
                            rowCount: 0,
                            users: []
                        },
                        null,
                        2
                    ),
                    asciiFlow: [
                        '[Cliente Blue Team]',
                        `  |  GET /api/users/search?username=${shortInput}`,
                        '  v',
                        '[UserController.searchUsers()] ---> [PreparedStatement.setString(1, input)]',
                        '                                       |  Payload tratado como literal',
                        '                                       v',
                        '                                    [HTTP 200] -> 0 filas (UNION bloqueado)'
                    ].join('\n')
                };
            }

            if (isSqli) {
                const requestCode = [
                    'POST /api/users/login HTTP/1.1',
                    'Host: localhost:8080',
                    'Content-Type: application/json',
                    '',
                    JSON.stringify({ username: input, password: 'x' })
                ].join('\n');

                if (mode === 'red') {
                    return {
                        requestLabel: 'Petición y respuesta HTTP · Red Team',
                        responseStatus: 'HTTP 200 OK · Auth Bypass',
                        requestCode,
                        responseCode: JSON.stringify(
                            {
                                status: 'SUCCESS',
                                mode: 'VULNERABLE (CWE-89)',
                                authenticated: true,
                                bypassed: true,
                                redTeamFlag: 'FLAG{UNSL_SQLI_AUTH_BYPASS_2026}',
                                executedQuery: `SELECT id, username, password, role FROM users WHERE username = '${input}' AND password = 'x'`,
                                user: { id: 1, username: 'rectorado_sec', role: 'ADMIN' }
                            },
                            null,
                            2
                        ),
                        asciiFlow: [
                            '[Cliente Red Team]',
                            `  |  POST /api/users/login (username=${shortInput})`,
                            '  v',
                            '[UserController.loginUser()] ---> [Statement.executeQuery(sqlVuln)]',
                            '                                     |  WHERE alterado -> tautología TRUE',
                            '                                     v',
                            '                                  [HTTP 200] -> FLAG{UNSL_SQLI_AUTH_BYPASS_2026}'
                        ].join('\n')
                    };
                }

                return {
                    requestLabel: 'Petición y respuesta HTTP · Blue Team',
                    responseStatus: 'HTTP 401 Unauthorized · Mitigado',
                    requestCode,
                    responseCode: JSON.stringify(
                        {
                            status: 'AUTH_FAILED',
                            mode: 'REMEDIATED (PreparedStatement)',
                            authenticated: false,
                            message: 'Credenciales inválidas.',
                            executedQuery:
                                'SELECT id, username, password, role FROM users WHERE username = ? AND password = ?'
                        },
                        null,
                        2
                    ),
                    asciiFlow: [
                        '[Cliente Blue Team]',
                        `  |  POST /api/users/login (username=${shortInput})`,
                        '  v',
                        '[UserController.loginUser()] ---> [PreparedStatement.setString(1, username)]',
                        '                                     |  No existe usuario literal con comillas',
                        '                                     v',
                        '                                  [HTTP 401] -> AUTH_FAILED (Bypass bloqueado)'
                    ].join('\n')
                };
            }

            const benignRequest = [
                `GET /api/users/search?username=${input} HTTP/1.1`,
                'Host: localhost:8080'
            ].join('\n');

            return {
                requestLabel:
                    mode === 'red'
                        ? 'Petición y respuesta HTTP · Red Team'
                        : 'Petición y respuesta HTTP · Blue Team',
                responseStatus: 'HTTP 200 OK · Consulta normal',
                requestCode: benignRequest,
                responseCode: JSON.stringify(
                    {
                        status: 'SUCCESS',
                        mode:
                            mode === 'red'
                                ? 'VULNERABLE (CWE-89)'
                                : 'REMEDIATED (PreparedStatement)',
                        executedQuery:
                            mode === 'red'
                                ? `SELECT id, username, password, role, ssn FROM users WHERE username = '${input}'`
                                : 'SELECT id, username, role FROM users WHERE username = ?',
                        rowCount: 1,
                        users: [{ id: 2, username: input, role: 'STUDENT' }]
                    },
                    null,
                    2
                ),
                asciiFlow: [
                    `[Cliente ${mode === 'red' ? 'Red Team' : 'Blue Team'}]`,
                    `  |  GET /api/users/search?username=${shortInput}`,
                    '  v',
                    `[UserController.searchUsers()] ---> [${mode === 'red' ? 'Statement' : 'PreparedStatement'}]`,
                    '                                       |  Consulta sin metacaracteres SQL',
                    '                                       v',
                    '                                    [HTTP 200] -> Registro público encontrado'
                ].join('\n')
            };
        }

        // cwe79
        const xssInput = String(rawInput || '').trim() || 'Alumno UNSL';
        const blacklistHit = /<script|<img|onerror/i.test(xssInput);
        const bypassHit =
            !blacklistHit &&
            (/<svg|<details|onload|ontoggle|onfocus|<iframe|<body|javascript:/i.test(xssInput) ||
                /<[a-z]/i.test(xssInput));

        const shortXss = truncateForFlow(xssInput, 36);

        if (blacklistHit) {
            const requestCode = [
                '# 1. XSS Reflejado',
                `GET /api/profile/greet?name=${xssInput} HTTP/1.1`,
                '',
                '# 2. XSS Almacenado (X-Lab-Session: mi-sesion)',
                `POST /api/profile/notes -> {"content": ${JSON.stringify(xssInput)}}`
            ].join('\n');

            if (mode === 'red') {
                const filteredStored = applyNaiveBlacklist(xssInput);
                return {
                    requestLabel: 'Petición y respuesta HTTP · Red Team',
                    responseStatus: 'HTTP 200 OK · XSS Reflejado + Filtro parcial',
                    requestCode,
                    responseCode: [
                        'HTTP/1.1 200 OK',
                        'Content-Type: text/html;charset=UTF-8',
                        'X-PurpleTeam-Mode: VULNERABLE (CWE-79)',
                        'X-PurpleTeam-CSP: ABSENT',
                        'X-PurpleTeam-Red-Flag: FLAG{UNSL_XSS_DOM_INJECTION_ALERT_2026}',
                        '',
                        `<h2>¡Bienvenido/a a la plataforma, ${xssInput}!</h2>`,
                        '',
                        `// Stored note en naiveBlacklistFilter(): "${filteredStored}" (mode: "VULNERABLE (Naive Blacklist)")`
                    ].join('\n'),
                    asciiFlow: [
                        '[Cliente Red Team]',
                        `  |  GET /api/profile/greet?name=${shortXss}`,
                        '  v',
                        '[ProfileController] ---> [HTML sin escape / naiveBlacklistFilter()]',
                        '                             |  Reflejado ejecuta DOM; lista negra reemplaza por [filtrado]',
                        '                             v',
                        '                          [HTTP 200] -> FLAG{UNSL_XSS_DOM_INJECTION_ALERT_2026}'
                    ].join('\n')
                };
            }

            const encoded = escapeHtmlText(xssInput);
            return {
                requestLabel: 'Petición y respuesta HTTP · Blue Team',
                responseStatus: 'HTTP 200 OK · Encode.forHtml + CSP',
                requestCode,
                responseCode: [
                    'HTTP/1.1 200 OK',
                    'Content-Type: text/html;charset=UTF-8',
                    "Content-Security-Policy: default-src 'self'; script-src 'none'; object-src 'none';",
                    'X-Content-Type-Options: nosniff',
                    '',
                    `<h2>¡Bienvenido/a a la plataforma, ${encoded}!</h2>`,
                    `// Stored note sanitizada: "${encoded}" (mode: "REMEDIATED (Sanitized)")`
                ].join('\n'),
                asciiFlow: [
                    '[Cliente Blue Team]',
                    `  |  GET /api/profile/greet?name=${shortXss}`,
                    '  v',
                    '[ProfileController] ---> [Encode.forHtml() + CSP script-src none]',
                    '                             |  Etiquetas neutralizadas como entidades HTML',
                    '                             v',
                    '                          [HTTP 200] -> Texto inerte + nosniff (Mitigado)'
                ].join('\n')
            };
        }

        if (bypassHit) {
            const requestCode = [
                'POST /api/profile/notes HTTP/1.1',
                'Content-Type: application/json',
                'X-Lab-Session: mi-sesion',
                '',
                JSON.stringify({ author: 'Alumno UNSL', content: xssInput })
            ].join('\n');

            if (mode === 'red') {
                return {
                    requestLabel: 'Petición y respuesta HTTP · Red Team',
                    responseStatus: 'HTTP 200 OK · Bypass de lista negra',
                    requestCode,
                    responseCode: JSON.stringify(
                        {
                            saved: true,
                            mode: 'VULNERABLE (Raw Stored)',
                            filtered: false,
                            storedContent: xssInput,
                            redTeamFlag: 'FLAG{UNSL_STORED_XSS_PERSISTENT_2026}'
                        },
                        null,
                        2
                    ),
                    asciiFlow: [
                        '[Cliente Red Team]',
                        `  |  POST /api/profile/notes (${shortXss})`,
                        '  v',
                        '[ProfileController] ---> [naiveBlacklistFilter(rawContent)]',
                        '                             |  Evade <script/<img/onerror -> persiste en H2',
                        '                             v',
                        '                          [HTTP 200] -> FLAG{UNSL_STORED_XSS_PERSISTENT_2026}'
                    ].join('\n')
                };
            }

            const encoded = escapeHtmlText(xssInput);
            return {
                requestLabel: 'Petición y respuesta HTTP · Blue Team',
                responseStatus: 'HTTP 200 OK · Encode.forHtml + CSP',
                requestCode,
                responseCode: JSON.stringify(
                    {
                        saved: true,
                        mode: 'REMEDIATED (Sanitized)',
                        filtered: false,
                        storedContent: encoded,
                        csp: "default-src 'self'; script-src 'none'; object-src 'none';"
                    },
                    null,
                    2
                ),
                asciiFlow: [
                    '[Cliente Blue Team]',
                    `  |  POST /api/profile/notes (${shortXss})`,
                    '  v',
                    '[ProfileController] ---> [Encode.forHtml(rawContent) + CSP]',
                    '                             |  Escape contextual bloquea todo evento HTML',
                    '                             v',
                    '                          [HTTP 200] -> REMEDIATED (Sanitized)'
                ].join('\n')
            };
        }

        const safeReq = [
            `GET /api/profile/greet?name=${xssInput} HTTP/1.1`,
            'Host: localhost:8080'
        ].join('\n');
        const safeText = mode === 'blue' ? escapeHtmlText(xssInput) : xssInput;

        return {
            requestLabel:
                mode === 'red'
                    ? 'Petición y respuesta HTTP · Red Team'
                    : 'Petición y respuesta HTTP · Blue Team',
            responseStatus:
                mode === 'blue'
                    ? 'HTTP 200 OK · Texto seguro + CSP'
                    : 'HTTP 200 OK · Texto plano (sin CSP)',
            requestCode: safeReq,
            responseCode: [
                'HTTP/1.1 200 OK',
                'Content-Type: text/html;charset=UTF-8',
                mode === 'blue'
                    ? "Content-Security-Policy: default-src 'self'; script-src 'none'; object-src 'none';"
                    : 'X-PurpleTeam-CSP: ABSENT',
                '',
                `<h2>¡Bienvenido/a a la plataforma, ${safeText}!</h2>`
            ].join('\n'),
            asciiFlow: [
                `[Cliente ${mode === 'red' ? 'Red Team' : 'Blue Team'}]`,
                `  |  GET /api/profile/greet?name=${shortXss}`,
                '  v',
                `[ProfileController] ---> [${mode === 'blue' ? 'Encode.forHtml() + CSP' : 'Plantilla HTML cruda'}]`,
                '                             |  Entrada sin etiquetas ejecutables',
                '                             v',
                '                          [HTTP 200] -> Saludo renderizado'
            ].join('\n')
        };
    }

    function initHeaderScrollState() {
        const sentinel = document.getElementById('top-sentinel');
        const header = document.getElementById('site-header');
        if (!sentinel || !header) {
            return;
        }

        if ('IntersectionObserver' in window) {
            const observer = new IntersectionObserver(
                (entries) => {
                    for (const entry of entries) {
                        header.classList.toggle('is-scrolled', !entry.isIntersecting);
                    }
                },
                { threshold: 0 }
            );
            observer.observe(sentinel);
            return;
        }

        const updateScroll = () => {
            header.classList.toggle('is-scrolled', window.scrollY > 4);
        };
        updateScroll();
        window.addEventListener('scroll', updateScroll, { passive: true });
    }

    function initMobileNav() {
        const navToggle = document.getElementById('nav-toggle');
        const siteNav = document.getElementById('site-nav');
        if (!navToggle || !siteNav) {
            return;
        }

        const setNavOpen = (isOpen) => {
            siteNav.classList.toggle('is-open', isOpen);
            navToggle.setAttribute('aria-expanded', String(isOpen));
        };

        navToggle.addEventListener('click', () => {
            setNavOpen(!siteNav.classList.contains('is-open'));
        });

        siteNav.querySelectorAll('a').forEach((link) => {
            link.addEventListener('click', () => {
                setNavOpen(false);
            });
        });

        document.addEventListener('keydown', (event) => {
            if (event.key === 'Escape' && siteNav.classList.contains('is-open')) {
                setNavOpen(false);
                navToggle.focus();
            }
        });
    }

    function bindTablistKeyboard(tablist, tabs, onActivate) {
        if (!tablist || tabs.length === 0) {
            return;
        }

        tablist.addEventListener('keydown', (event) => {
            const currentIndex = tabs.indexOf(document.activeElement);
            if (currentIndex === -1) {
                return;
            }

            let nextIndex = null;
            if (event.key === 'ArrowRight') {
                nextIndex = (currentIndex + 1) % tabs.length;
            } else if (event.key === 'ArrowLeft') {
                nextIndex = (currentIndex - 1 + tabs.length) % tabs.length;
            } else if (event.key === 'Home') {
                nextIndex = 0;
            } else if (event.key === 'End') {
                nextIndex = tabs.length - 1;
            }

            if (nextIndex === null) {
                return;
            }

            event.preventDefault();
            const targetTab = tabs[nextIndex];
            onActivate(targetTab);
            targetTab.focus();
        });
    }

    async function copyTextWithFallback(text) {
        if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
            try {
                await navigator.clipboard.writeText(text);
                return true;
            } catch (_err) {
                // Fallback below for restricted or non-secure contexts
            }
        }

        const textarea = document.createElement('textarea');
        textarea.value = text;
        textarea.setAttribute('readonly', '');
        textarea.style.position = 'fixed';
        textarea.style.top = '-9999px';
        textarea.style.left = '-9999px';
        document.body.appendChild(textarea);
        textarea.select();

        let copied = false;
        try {
            copied = document.execCommand('copy');
        } catch (_err) {
            copied = false;
        }
        document.body.removeChild(textarea);
        return copied;
    }

    async function triggerButtonCopy(button, textToCopy) {
        if (!copyOriginalLabels.has(button)) {
            copyOriginalLabels.set(button, button.textContent.trim() || 'Copiar');
        }

        const succeeded = await copyTextWithFallback(textToCopy);
        if (!succeeded) {
            announceLive('No se pudo copiar automáticamente al portapapeles.');
            return;
        }

        const previousTimer = copyActiveTimers.get(button);
        if (previousTimer) {
            window.clearTimeout(previousTimer);
        }

        button.classList.add('is-copied');
        button.textContent = '¡Copiado!';
        announceLive('Contenido copiado al portapapeles.');

        const timerId = window.setTimeout(() => {
            button.classList.remove('is-copied');
            button.textContent = copyOriginalLabels.get(button) || 'Copiar';
            copyActiveTimers.delete(button);
        }, 2000);

        copyActiveTimers.set(button, timerId);
    }

    function initClipboardButtons() {
        const buttons = Array.from(document.querySelectorAll('.copy-btn[data-copy-target]'));
        buttons.forEach((button) => {
            copyOriginalLabels.set(button, button.textContent.trim() || 'Copiar');

            button.addEventListener('click', () => {
                const targetId = button.dataset.copyTarget;
                const targetEl = targetId ? document.getElementById(targetId) : null;
                if (!targetEl) {
                    return;
                }
                triggerButtonCopy(button, targetEl.textContent || '');
            });
        });
    }

    function initAsciiBg(simStage) {
        const section = document.getElementById('simulador');
        const canvas = document.getElementById('ascii-bg');
        if (!section || !canvas) {
            return null;
        }

        const ctx = canvas.getContext('2d');
        if (!ctx) {
            return null;
        }

        const offscreen = document.createElement('canvas');
        offscreen.width = 280;
        offscreen.height = 140;
        const offCtx = offscreen.getContext('2d', { willReadFrequently: true });
        if (!offCtx) {
            return null;
        }

        const bgState = {
            scrollLightOffset: 0,
            light: { x: 0.5, y: 0.42 },
            glitchUntil: 0,
            rafId: null,
            isInView: true,
            width: 0,
            height: 0
        };

        let themeTokens = readThemeTokens();

        const drawMrRobot = (ctxTarget, w, h) => {
            ctxTarget.fillStyle = '#000000';
            ctxTarget.fillRect(0, 0, w, h);

            ctxTarget.save();
            ctxTarget.translate(w / 2, h / 2);

            // Hoodie arch silhouette
            ctxTarget.beginPath();
            ctxTarget.moveTo(-88, 70);
            ctxTarget.quadraticCurveTo(-82, -52, 0, -64);
            ctxTarget.quadraticCurveTo(82, -52, 88, 70);
            ctxTarget.closePath();
            ctxTarget.fillStyle = '#3f3f46';
            ctxTarget.fill();
            ctxTarget.lineWidth = 4;
            ctxTarget.strokeStyle = '#71717a';
            ctxTarget.stroke();

            // Inner dark hood cavity
            ctxTarget.beginPath();
            ctxTarget.ellipse(0, 6, 52, 56, 0, 0, Math.PI * 2);
            ctxTarget.fillStyle = '#09090b';
            ctxTarget.fill();

            // Iconic mask face
            const maskGrad = ctxTarget.createRadialGradient(-8, -12, 8, 0, 0, 56);
            maskGrad.addColorStop(0, '#ffffff');
            maskGrad.addColorStop(0.7, '#d4d4d8');
            maskGrad.addColorStop(1, '#71717a');

            ctxTarget.beginPath();
            ctxTarget.moveTo(0, -48);
            ctxTarget.bezierCurveTo(36, -48, 44, -18, 40, 12);
            ctxTarget.bezierCurveTo(36, 40, 18, 56, 0, 58);
            ctxTarget.bezierCurveTo(-18, 56, -36, 40, -40, 12);
            ctxTarget.bezierCurveTo(-44, -18, -36, -48, 0, -48);
            ctxTarget.closePath();
            ctxTarget.fillStyle = maskGrad;
            ctxTarget.fill();
            ctxTarget.lineWidth = 2.5;
            ctxTarget.strokeStyle = '#ffffff';
            ctxTarget.stroke();

            // Sharp angled eyebrows
            ctxTarget.strokeStyle = '#000000';
            ctxTarget.lineWidth = 5;
            ctxTarget.lineCap = 'round';
            ctxTarget.beginPath();
            ctxTarget.moveTo(-29, -15);
            ctxTarget.quadraticCurveTo(-18, -25, -7, -14);
            ctxTarget.stroke();

            ctxTarget.beginPath();
            ctxTarget.moveTo(7, -14);
            ctxTarget.quadraticCurveTo(18, -25, 29, -15);
            ctxTarget.stroke();

            // Expressive dark eye cutouts + monocle rim
            ctxTarget.fillStyle = '#000000';
            ctxTarget.beginPath();
            ctxTarget.ellipse(-17, -4, 9, 5.5, -0.1, 0, Math.PI * 2);
            ctxTarget.fill();
            ctxTarget.beginPath();
            ctxTarget.ellipse(17, -4, 9, 5.5, 0.1, 0, Math.PI * 2);
            ctxTarget.fill();

            ctxTarget.strokeStyle = '#27272a';
            ctxTarget.lineWidth = 2;
            ctxTarget.beginPath();
            ctxTarget.arc(17, -4, 11.5, 0, Math.PI * 2);
            ctxTarget.stroke();

            // Nose ridge shadow
            ctxTarget.strokeStyle = '#3f3f46';
            ctxTarget.lineWidth = 2.2;
            ctxTarget.beginPath();
            ctxTarget.moveTo(0, -10);
            ctxTarget.lineTo(-2, 10);
            ctxTarget.lineTo(3, 12);
            ctxTarget.stroke();

            // Arched curled mustache
            ctxTarget.strokeStyle = '#000000';
            ctxTarget.lineWidth = 4.5;
            ctxTarget.beginPath();
            ctxTarget.moveTo(0, 20);
            ctxTarget.quadraticCurveTo(-15, 13, -27, 24);
            ctxTarget.quadraticCurveTo(-32, 27, -28, 19);
            ctxTarget.stroke();

            ctxTarget.beginPath();
            ctxTarget.moveTo(0, 20);
            ctxTarget.quadraticCurveTo(15, 13, 27, 24);
            ctxTarget.quadraticCurveTo(32, 27, 28, 19);
            ctxTarget.stroke();

            // Smile + goatee accent
            ctxTarget.lineWidth = 3;
            ctxTarget.beginPath();
            ctxTarget.moveTo(-14, 33);
            ctxTarget.quadraticCurveTo(0, 41, 14, 33);
            ctxTarget.stroke();

            ctxTarget.beginPath();
            ctxTarget.moveTo(-4, 46);
            ctxTarget.lineTo(0, 52);
            ctxTarget.lineTo(4, 46);
            ctxTarget.stroke();

            ctxTarget.restore();
        };

        drawMrRobot(offCtx, offscreen.width, offscreen.height);
        const cachedImageData = offCtx.getImageData(0, 0, offscreen.width, offscreen.height).data;

        const getPalette = () => {
            const activeMode = (simStage && simStage.dataset.mode) || 'red';
            if (activeMode === 'blue') {
                return {
                    dim: themeTokens.ansiGreen,
                    mid: themeTokens.inkPrimary,
                    bright: themeTokens.ansiGreen
                };
            }
            return {
                dim: themeTokens.ansiRed,
                mid: themeTokens.inkPrimary,
                bright: themeTokens.inkPrimary
            };
        };

        const syncCanvasDimensions = () => {
            const rect = section.getBoundingClientRect();
            const width = Math.max(0, Math.floor(rect.width));
            const height = Math.max(0, Math.floor(rect.height));
            if (width === 0 || height === 0) {
                return false;
            }

            const dpr = Math.min(window.devicePixelRatio || 1, 2);
            const targetW = Math.round(width * dpr);
            const targetH = Math.round(height * dpr);

            if (canvas.width !== targetW || canvas.height !== targetH) {
                canvas.width = targetW;
                canvas.height = targetH;
            }

            bgState.width = width;
            bgState.height = height;
            ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
            return true;
        };

        const renderFrame = () => {
            if (!syncCanvasDimensions()) {
                return;
            }

            const now = performance.now();
            const width = bgState.width;
            const height = bgState.height;

            ctx.clearRect(0, 0, width, height);

            const cols = width < 640 ? 48 : 96;
            const cellW = width / cols;
            const cellH = Math.max(12, cellW * 1.75);
            const rows = Math.max(16, Math.floor(height / cellH));
            const yOffset = (height - rows * cellH) / 2;

            const palette = getPalette();
            const fontSize = Math.max(9, Math.floor(cellH * 0.85));
            ctx.font = `600 ${fontSize}px "JetBrains Mono", ui-monospace, monospace`;
            ctx.textBaseline = 'top';

            const srcW = offscreen.width;
            const srcH = offscreen.height;
            const lx = bgState.light.x;
            const ly = bgState.light.y;
            const isGlitching = !reducedMotionMq.matches && now < bgState.glitchUntil;
            const glitchPhase = Math.floor(now / 36);

            for (let row = 0; row < rows; row += 1) {
                const ny = (row + 0.5) / rows;
                const sy = Math.min(srcH - 1, Math.floor(ny * srcH));
                let rowColOffset = 0;
                if (isGlitching && (row + glitchPhase) % 5 === 0) {
                    rowColOffset = (row % 2 === 0 ? 1 : -1) * (1 + (row % 2));
                }

                for (let col = 0; col < cols; col += 1) {
                    const sampleCol = Math.min(cols - 1, Math.max(0, col + rowColOffset));
                    const nx = (sampleCol + 0.5) / cols;
                    const sx = Math.min(srcW - 1, Math.floor(nx * srcW));
                    const idx = (sy * srcW + sx) * 4;

                    const r = cachedImageData[idx];
                    const g = cachedImageData[idx + 1];
                    const b = cachedImageData[idx + 2];
                    const baseLum = (0.299 * r + 0.587 * g + 0.114 * b) / 255;

                    if (baseLum <= 0.03) {
                        continue;
                    }

                    const dx = nx - lx;
                    const dy = (ny - ly) * 0.72;
                    const dist = Math.sqrt(dx * dx + dy * dy);
                    const lightFactor = Math.max(0.32, 1.28 - dist * 1.45);
                    const litLum = Math.min(1, baseLum * lightFactor + 0.05);

                    const charIndex = Math.min(
                        ASCII_RAMP.length - 1,
                        Math.floor(litLum * ASCII_RAMP.length)
                    );
                    const ch = ASCII_RAMP[charIndex];
                    if (ch === ' ') {
                        continue;
                    }

                    if (lightFactor > 0.96 && litLum > 0.62) {
                        ctx.fillStyle = palette.bright;
                    } else if (litLum > 0.36) {
                        ctx.fillStyle = palette.mid;
                    } else {
                        ctx.fillStyle = palette.dim;
                    }
                    ctx.fillText(ch, col * cellW, yOffset + row * cellH);
                }
            }
        };

        const stopLoop = () => {
            if (bgState.rafId !== null) {
                window.cancelAnimationFrame(bgState.rafId);
                bgState.rafId = null;
            }
        };

        const tick = (timestamp) => {
            if (document.hidden || !bgState.isInView || reducedMotionMq.matches) {
                bgState.rafId = null;
                return;
            }

            const t = timestamp * 0.001;
            bgState.light.x = 0.5 + 0.24 * Math.cos(t * 0.45);
            bgState.light.y = Math.min(
                0.88,
                Math.max(0.12, 0.42 + 0.16 * Math.sin(t * 0.65) + bgState.scrollLightOffset)
            );

            renderFrame();
            bgState.rafId = window.requestAnimationFrame(tick);
        };

        const startLoop = () => {
            if (reducedMotionMq.matches) {
                stopLoop();
                bgState.light = { x: 0.5, y: 0.42 };
                renderFrame();
                return;
            }
            if (document.hidden || !bgState.isInView || bgState.rafId !== null) {
                return;
            }
            bgState.rafId = window.requestAnimationFrame(tick);
        };

        let viewObserver = null;
        if ('IntersectionObserver' in window) {
            viewObserver = new IntersectionObserver(
                (entries) => {
                    for (const entry of entries) {
                        bgState.isInView = entry.isIntersecting;
                        if (bgState.isInView) {
                            startLoop();
                        } else {
                            stopLoop();
                        }
                    }
                },
                { threshold: 0 }
            );
            viewObserver.observe(section);
        }

        let resizeObserver = null;
        if ('ResizeObserver' in window) {
            resizeObserver = new ResizeObserver(() => {
                renderFrame();
            });
            resizeObserver.observe(section);
        }

        const handleVisibility = () => {
            if (document.hidden) {
                stopLoop();
            } else {
                startLoop();
            }
        };

        const handleReducedMotionChange = () => {
            if (reducedMotionMq.matches) {
                stopLoop();
                bgState.light = { x: 0.5, y: 0.42 };
                renderFrame();
            } else {
                startLoop();
            }
        };

        document.addEventListener('visibilitychange', handleVisibility);
        if (typeof reducedMotionMq.addEventListener === 'function') {
            reducedMotionMq.addEventListener('change', handleReducedMotionChange);
        }

        window.addEventListener('beforeunload', () => {
            stopLoop();
            if (viewObserver) {
                viewObserver.disconnect();
            }
            if (resizeObserver) {
                resizeObserver.disconnect();
            }
            document.removeEventListener('visibilitychange', handleVisibility);
        });

        renderFrame();
        startLoop();

        return {
            syncMode() {
                renderFrame();
            },
            refreshTheme() {
                themeTokens = readThemeTokens();
                renderFrame();
            },
            triggerShear() {
                if (!reducedMotionMq.matches) {
                    bgState.glitchUntil = performance.now() + 220;
                }
            },
            setScrollLightOffset(offset) {
                bgState.scrollLightOffset = Math.min(0.2, Math.max(-0.2, offset));
            }
        };
    }

    function initSimulator(asciiBgController, indicatorsController) {
        const stage = document.getElementById('sim-stage');
        if (!stage) {
            return null;
        }

        const simTablist = stage.querySelector('.sim-tabs[role="tablist"]');
        const modeSwitch = stage.querySelector('.mode-switch');
        const moduleTabs = Array.from(stage.querySelectorAll('.sim-tab[data-sim-module]'));
        const modeButtons = Array.from(stage.querySelectorAll('.mode-btn[data-sim-mode]'));

        const payloadForm = document.getElementById('sim-payload-form');
        const payloadInput = document.getElementById('sim-payload-input');
        const presetsContainer = document.getElementById('sim-presets');
        const asciiFlowEl = document.getElementById('sim-ascii-flow');

        const fields = {
            title: document.getElementById('sim-cwe-title'),
            filePath: document.getElementById('sim-file-path'),
            summary: document.getElementById('sim-summary'),
            requestLabel: document.getElementById('sim-request-label'),
            responseStatus: document.getElementById('sim-response-status'),
            requestCode: document.getElementById('sim-request-code'),
            responseCode: document.getElementById('sim-response-code'),
            javaLabel: document.getElementById('sim-java-label'),
            javaCode: document.getElementById('sim-java-code')
        };

        const activeModuleTab =
            moduleTabs.find((tab) => tab.getAttribute('aria-selected') === 'true') || moduleTabs[0];
        const activeModeBtn =
            modeButtons.find((btn) => btn.getAttribute('aria-pressed') === 'true') || modeButtons[0];

        const state = {
            module: (activeModuleTab && activeModuleTab.dataset.simModule) || 'cwe22',
            mode: (activeModeBtn && activeModeBtn.dataset.simMode) || stage.dataset.mode || 'red'
        };

        let switchAnimTimer = null;
        let executingTimer = null;
        let flowAnimTimer = null;

        const cancelFlowAnimation = () => {
            if (flowAnimTimer) {
                window.clearTimeout(flowAnimTimer);
                flowAnimTimer = null;
            }
        };

        const triggerExecutingPulse = () => {
            if (reducedMotionMq.matches) {
                return;
            }
            if (executingTimer) {
                window.clearTimeout(executingTimer);
            }
            stage.classList.remove('is-executing');
            window.requestAnimationFrame(() => {
                stage.classList.add('is-executing');
                executingTimer = window.setTimeout(() => {
                    stage.classList.remove('is-executing');
                    executingTimer = null;
                }, 280);
            });
        };

        const renderPresets = (moduleKey) => {
            if (!presetsContainer) {
                return;
            }
            const presets = PAYLOAD_PRESETS[moduleKey] || [];
            const buttons = presets.map((preset) => {
                const btn = document.createElement('button');
                btn.type = 'button';
                btn.className = 'sim-preset-btn';
                btn.dataset.payload = preset.payload;
                btn.textContent = preset.label;
                btn.addEventListener('click', () => {
                    if (payloadInput) {
                        payloadInput.value = preset.payload;
                    }
                    renderPayloadEvaluation(true);
                });
                return btn;
            });
            presetsContainer.replaceChildren(...buttons);
        };

        const renderPayloadEvaluation = (animateFlow = false) => {
            cancelFlowAnimation();
            const currentPayload = payloadInput ? payloadInput.value : '';
            const evalResult = evaluatePayload(state.module, state.mode, currentPayload);

            if (fields.requestLabel) fields.requestLabel.textContent = evalResult.requestLabel;
            if (fields.responseStatus) fields.responseStatus.textContent = evalResult.responseStatus;
            if (fields.requestCode) fields.requestCode.textContent = evalResult.requestCode;
            if (fields.responseCode) fields.responseCode.textContent = evalResult.responseCode;

            if (!asciiFlowEl) {
                return;
            }

            if (animateFlow) {
                triggerExecutingPulse();
                if (state.mode === 'red' && asciiBgController) {
                    asciiBgController.triggerShear();
                }
            }

            if (!animateFlow || reducedMotionMq.matches) {
                asciiFlowEl.textContent = evalResult.asciiFlow;
                return;
            }

            const lines = evalResult.asciiFlow.split('\n');
            let lineCount = 1;
            asciiFlowEl.textContent = lines.slice(0, lineCount).join('\n');

            const revealNextLine = () => {
                lineCount += 1;
                asciiFlowEl.textContent = lines.slice(0, lineCount).join('\n');
                if (lineCount < lines.length) {
                    flowAnimTimer = window.setTimeout(revealNextLine, 25);
                } else {
                    flowAnimTimer = null;
                }
            };

            if (lines.length > 1) {
                flowAnimTimer = window.setTimeout(revealNextLine, 25);
            }
        };

        const render = (resetPayloadToPrimary) => {
            const moduleEntry = SIMULATOR_DATA[state.module];
            const viewData = moduleEntry && moduleEntry[state.mode];
            if (!viewData) {
                return;
            }

            stage.dataset.mode = state.mode;

            moduleTabs.forEach((tab) => {
                const isSelected = tab.dataset.simModule === state.module;
                tab.classList.toggle('is-active', isSelected);
                tab.setAttribute('aria-selected', String(isSelected));
                tab.setAttribute('tabindex', isSelected ? '0' : '-1');
            });

            modeButtons.forEach((btn) => {
                const isPressed = btn.dataset.simMode === state.mode;
                btn.classList.toggle('is-active', isPressed);
                btn.setAttribute('aria-pressed', String(isPressed));
            });

            if (indicatorsController) {
                if (simTablist) indicatorsController.syncContainer(simTablist);
                if (modeSwitch) indicatorsController.syncContainer(modeSwitch);
            }

            if (fields.title) fields.title.textContent = viewData.title;
            if (fields.filePath) fields.filePath.textContent = viewData.filePath;
            if (fields.summary) fields.summary.textContent = viewData.summary;
            if (fields.javaLabel) fields.javaLabel.textContent = viewData.javaLabel;
            if (fields.javaCode) fields.javaCode.textContent = viewData.javaCode;

            if (resetPayloadToPrimary) {
                renderPresets(state.module);
                const primaryPreset = PAYLOAD_PRESETS[state.module] && PAYLOAD_PRESETS[state.module][0];
                if (payloadInput && primaryPreset) {
                    payloadInput.value = primaryPreset.payload;
                }
            }

            renderPayloadEvaluation(false);
        };

        const triggerSwitchAnimation = () => {
            if (reducedMotionMq.matches) {
                return;
            }
            if (switchAnimTimer) {
                window.clearTimeout(switchAnimTimer);
            }
            stage.classList.remove('is-switching');
            window.requestAnimationFrame(() => {
                stage.classList.add('is-switching');
                switchAnimTimer = window.setTimeout(() => {
                    stage.classList.remove('is-switching');
                    switchAnimTimer = null;
                }, 190);
            });
        };

        const selectModule = (nextModule) => {
            if (!nextModule || !SIMULATOR_DATA[nextModule]) {
                return;
            }
            state.module = nextModule;
            render(true);
            triggerSwitchAnimation();
        };

        const selectModuleTab = (tab) => {
            selectModule(tab && tab.dataset.simModule);
        };

        const setMode = (nextMode) => {
            if (nextMode !== 'red' && nextMode !== 'blue') {
                return;
            }
            state.mode = nextMode;
            render(false);
            triggerSwitchAnimation();
            if (asciiBgController) {
                asciiBgController.syncMode();
            }
        };

        moduleTabs.forEach((tab) => {
            tab.addEventListener('click', () => {
                selectModuleTab(tab);
            });
        });

        bindTablistKeyboard(simTablist, moduleTabs, selectModuleTab);

        modeButtons.forEach((btn) => {
            btn.addEventListener('click', () => {
                setMode(btn.dataset.simMode);
            });
        });

        if (payloadForm) {
            payloadForm.addEventListener('submit', (event) => {
                event.preventDefault();
                renderPayloadEvaluation(true);
            });
        }

        render(true);

        return { setMode, selectModule };
    }

    function initTablistGroup(containerSelector, tabSelector, getPanelId, onActivated, indicatorsController) {
        const container = document.querySelector(containerSelector);
        if (!container) {
            return;
        }

        const tabs = Array.from(container.querySelectorAll(tabSelector));
        if (tabs.length === 0) {
            return;
        }

        const activateTab = (activeTab, notify = true) => {
            tabs.forEach((tab) => {
                const isSelected = tab === activeTab;
                tab.classList.toggle('is-active', isSelected);
                tab.setAttribute('aria-selected', String(isSelected));
                tab.setAttribute('tabindex', isSelected ? '0' : '-1');

                const panelId = tab.getAttribute('aria-controls') || getPanelId(tab);
                const panel = panelId ? document.getElementById(panelId) : null;
                if (panel) {
                    panel.hidden = !isSelected;
                }
            });

            if (indicatorsController) {
                indicatorsController.syncContainer(container);
            }

            if (notify && typeof onActivated === 'function') {
                onActivated();
            }
        };

        tabs.forEach((tab) => {
            tab.addEventListener('click', () => {
                activateTab(tab, true);
            });
        });

        bindTablistKeyboard(container, tabs, (tab) => activateTab(tab, true));

        const initialTab =
            tabs.find((tab) => tab.getAttribute('aria-selected') === 'true') ||
            tabs.find((tab) => tab.classList.contains('is-active')) ||
            tabs[0];
        activateTab(initialTab, false);
    }

    function normalizeForSearch(value) {
        return String(value || '')
            .normalize('NFD')
            .replace(/[\u0300-\u036f]/g, '')
            .toLowerCase()
            .trim();
    }

    function initGlossaryFilter() {
        const searchInput = document.getElementById('glossary-search');
        const countEl = document.getElementById('glossary-count');
        const emptyEl = document.getElementById('glossary-empty');
        const items = Array.from(document.querySelectorAll('.glossary-item'));

        if (!searchInput || items.length === 0) {
            return;
        }

        const indexedItems = items.map((item) => ({
            element: item,
            searchableText: normalizeForSearch(
                `${item.dataset.term || ''} ${item.textContent || ''}`
            )
        }));

        const applyFilter = () => {
            const query = normalizeForSearch(searchInput.value);
            let visibleCount = 0;

            indexedItems.forEach(({ element, searchableText }) => {
                const matches = query === '' || searchableText.includes(query);
                element.hidden = !matches;
                if (matches) {
                    visibleCount += 1;
                }
            });

            if (countEl) {
                countEl.textContent =
                    visibleCount === 1 ? '1 término' : `${visibleCount} términos`;
            }

            if (emptyEl) {
                emptyEl.hidden = visibleCount > 0;
            }
        };

        searchInput.addEventListener('input', applyFilter);
        searchInput.addEventListener('search', applyFilter);
        applyFilter();

        return {
            filterTerm(term) {
                searchInput.value = String(term || '');
                applyFilter();
            }
        };
    }

    function initHackerShell(simController, themeController) {
        const shellEl = document.getElementById('hacker-shell');
        const form = document.getElementById('shell-form');
        const input = document.getElementById('shell-input');
        const output = document.getElementById('shell-output');
        if (!form || !input || !output) {
            return;
        }

        const SHELL_COMMANDS = [
            'help',
            'theme',
            'neofetch',
            'fsociety',
            'whoami',
            'ls',
            'cat flag.txt',
            'scan',
            'cwe',
            'ctf',
            'red',
            'blue',
            'clear'
        ];
        const cmdHistory = [];
        let historyIndex = 0;
        let draftInput = '';
        let scanTimers = [];

        const clearScanTimers = () => {
            scanTimers.forEach((id) => window.clearTimeout(id));
            scanTimers = [];
        };

        const appendShellLine = (text, className) => {
            const line = document.createElement('div');
            line.className = className ? `shell-line ${className}` : 'shell-line';
            line.textContent = text;
            output.appendChild(line);

            while (output.children.length > 24) {
                output.firstElementChild.remove();
            }

            output.scrollTop = output.scrollHeight;
        };

        const longestCommonPrefix = (items) => {
            if (items.length === 0) {
                return '';
            }
            let prefix = items[0];
            for (let i = 1; i < items.length; i += 1) {
                while (!items[i].startsWith(prefix) && prefix.length > 0) {
                    prefix = prefix.slice(0, -1);
                }
            }
            return prefix;
        };

        input.addEventListener('keydown', (event) => {
            if (event.key === 'ArrowUp') {
                if (cmdHistory.length === 0) {
                    return;
                }
                event.preventDefault();
                if (historyIndex === cmdHistory.length) {
                    draftInput = input.value;
                }
                if (historyIndex > 0) {
                    historyIndex -= 1;
                    input.value = cmdHistory[historyIndex];
                    const len = input.value.length;
                    input.setSelectionRange(len, len);
                }
                return;
            }

            if (event.key === 'ArrowDown') {
                if (cmdHistory.length === 0) {
                    return;
                }
                event.preventDefault();
                if (historyIndex < cmdHistory.length - 1) {
                    historyIndex += 1;
                    input.value = cmdHistory[historyIndex];
                } else if (historyIndex === cmdHistory.length - 1) {
                    historyIndex = cmdHistory.length;
                    input.value = draftInput;
                }
                const len = input.value.length;
                input.setSelectionRange(len, len);
                return;
            }

            if (event.key === 'Tab') {
                event.preventDefault();
                const typed = input.value.trimStart().toLowerCase();
                if (!typed) {
                    appendShellLine(`Comandos: ${SHELL_COMMANDS.join(', ')}`, 'is-muted');
                    return;
                }
                const matches = SHELL_COMMANDS.filter((c) => c.startsWith(typed));
                if (matches.length === 1) {
                    input.value = matches[0];
                    const len = input.value.length;
                    input.setSelectionRange(len, len);
                } else if (matches.length > 1) {
                    const common = longestCommonPrefix(matches);
                    if (common.length > typed.length) {
                        input.value = common;
                        const len = input.value.length;
                        input.setSelectionRange(len, len);
                    }
                    appendShellLine(matches.join('  '), 'is-muted');
                }
            }
        });

        document.addEventListener('keydown', (event) => {
            if (event.key !== '/' || event.ctrlKey || event.metaKey || event.altKey) {
                return;
            }
            const cmdPalette = document.getElementById('cmd-palette');
            if (cmdPalette && cmdPalette.open) {
                return;
            }
            const active = document.activeElement;
            const tag = active ? active.tagName : '';
            if (
                tag === 'INPUT' ||
                tag === 'TEXTAREA' ||
                tag === 'SELECT' ||
                (active && active.isContentEditable)
            ) {
                return;
            }

            event.preventDefault();
            const currentNav = document.querySelector('#site-nav a.is-current');
            const glossarySearch = document.getElementById('glossary-search');
            const scrollBehavior = reducedMotionMq.matches ? 'auto' : 'smooth';

            if (
                currentNav &&
                currentNav.getAttribute('href') === '#glosario' &&
                glossarySearch
            ) {
                glossarySearch.scrollIntoView({ behavior: scrollBehavior, block: 'center' });
                glossarySearch.focus({ preventScroll: true });
                return;
            }

            if (shellEl) {
                shellEl.scrollIntoView({ behavior: scrollBehavior, block: 'center' });
            }
            input.focus({ preventScroll: true });
        });

        form.addEventListener('submit', (event) => {
            event.preventDefault();
            const raw = input.value.trim();
            input.value = '';
            if (!raw) {
                return;
            }

            cmdHistory.push(raw);
            if (cmdHistory.length > 40) {
                cmdHistory.shift();
            }
            historyIndex = cmdHistory.length;
            draftInput = '';

            const cmd = raw.toLowerCase();

            if (cmd === 'clear') {
                clearScanTimers();
                output.replaceChildren();
                return;
            }

            appendShellLine(`unsl@ciberlab:~$ ${raw}`, 'is-cmd');

            if (cmd === 'help') {
                appendShellLine(
                    'Comandos: help, theme, neofetch, fsociety, ls, cat flag.txt, whoami, scan, cwe, ctf, red, blue, clear',
                    'is-muted'
                );
                return;
            }

            if (cmd === 'theme' || cmd.startsWith('theme ')) {
                const requested = cmd.slice(5).trim();
                if (!requested) {
                    appendShellLine(
                        `Temas Omarchy: ${VALID_THEMES.join(', ')} (uso: theme nord)`,
                        'is-muted'
                    );
                    return;
                }
                if (themeController && themeController.applyTheme(requested, true)) {
                    appendShellLine(`Tema aplicado: ${requested}.`, 'is-cmd');
                } else {
                    appendShellLine(
                        `Tema desconocido: "${requested}". Disponibles: ${VALID_THEMES.join(', ')}`,
                        'is-warn'
                    );
                }
                return;
            }

            if (cmd === 'neofetch') {
                appendShellLine('unsl@ciberlab', 'is-cmd');
                appendShellLine('OS: Linux (Sala de Máquinas UNSL)');
                appendShellLine('Kernel: Java 17 · Spring Boot · H2 Read-Only (CIBERLAB_RO)');
                appendShellLine('Módulos: CWE-22 (Path Traversal) | CWE-89 (SQLi) | CWE-79 (XSS)');
                appendShellLine('CTF: 6 desafíos encadenados (750 pts máx)');
                appendShellLine(
                    'Docente: Alicia D. Castro · Ayudantes: A. Alume, E. Del Castillo, R. Santa',
                    'is-muted'
                );
                return;
            }

            if (cmd === 'fsociety' || cmd === 'hello') {
                appendShellLine('   .------.   [ fsociety :: unsl-lab ]', 'is-warn');
                appendShellLine('  /  ^  ^  \\  ( o )   ( o )  ==={======}', 'is-warn');
                appendShellLine('  \\  \\__/  /   \\  `---\'  /   // UNSL //', 'is-warn');
                appendShellLine(
                    'hello, friend. Todo lo que aprendés acá es para defender sistemas reales.',
                    'is-muted'
                );
                return;
            }

            if (cmd === 'ls') {
                appendShellLine(
                    'LAB_MANUAL.md  FileController.java  UserController.java  ProfileController.java  storage/'
                );
                return;
            }

            if (cmd === 'cat flag.txt') {
                appendShellLine(
                    'cat: flag.txt: Permiso denegado. Explotá CWE-22 en el simulador o laboratorio.',
                    'is-warn'
                );
                return;
            }

            if (cmd === 'whoami') {
                appendShellLine('unsl@ciberlab (Purple Team · Escuela de Informática UNSL)');
                return;
            }

            if (cmd === 'scan') {
                clearScanTimers();
                const scanLines = [
                    { text: 'Escaneando endpoints en http://localhost:8080...', cls: 'is-muted' },
                    { text: '[200] GET  /api/files/download    [CWE-22 Path Traversal]', cls: '' },
                    { text: '[200] POST /api/users/login       [CWE-89 Auth Bypass]', cls: '' },
                    { text: '[200] GET  /api/users/search      [CWE-89 UNION & Blind]', cls: '' },
                    { text: '[200] GET  /api/profile/greet     [CWE-79 Reflected XSS]', cls: '' },
                    { text: '[200] POST /api/profile/notes     [CWE-79 Stored XSS]', cls: '' },
                    { text: 'Reconocimiento finalizado: 5 endpoints de práctica activos.', cls: 'is-cmd' }
                ];

                if (reducedMotionMq.matches) {
                    scanLines.forEach((item) => appendShellLine(item.text, item.cls));
                    return;
                }

                scanLines.forEach((item, index) => {
                    const timerId = window.setTimeout(() => {
                        appendShellLine(item.text, item.cls);
                    }, index * 90);
                    scanTimers.push(timerId);
                });
                return;
            }

            if (cmd === 'cwe') {
                appendShellLine('Módulos activos: CWE-22 (Path Traversal), CWE-89 (SQLi), CWE-79 (XSS)');
                const simEl = document.getElementById('sim-stage');
                if (simEl) {
                    simEl.scrollIntoView({
                        behavior: reducedMotionMq.matches ? 'auto' : 'smooth',
                        block: 'start'
                    });
                }
                return;
            }

            if (cmd === 'ctf') {
                appendShellLine('CTF Día 3: 6 desafíos (1A..3B), 750 pts máx. Pistas -25 pts.');
                const ctfEl = document.getElementById('ctf');
                if (ctfEl) {
                    ctfEl.scrollIntoView({
                        behavior: reducedMotionMq.matches ? 'auto' : 'smooth',
                        block: 'start'
                    });
                }
                return;
            }

            if (cmd === 'red' || cmd === 'blue') {
                if (simController && typeof simController.setMode === 'function') {
                    simController.setMode(cmd);
                }
                appendShellLine(
                    cmd === 'red'
                        ? 'Perspectiva cambiada a Red Team (ataque activo).'
                        : 'Perspectiva cambiada a Blue Team (mitigación Java activa).',
                    'is-cmd'
                );
                return;
            }

            appendShellLine(`Comando no reconocido: "${raw}". Escribí 'help'.`, 'is-warn');
        });
    }

    function initScrollCraft(asciiBgController) {
        const scrollProgressEl = document.getElementById('scroll-progress');
        const scrollTelemetryEl = document.getElementById('scroll-telemetry');
        const asciiBgSectionEl = document.getElementById('simulador');
        const revealTargets = Array.from(document.querySelectorAll('[data-reveal], [data-stagger]'));
        const staggerContainers = Array.from(document.querySelectorAll('[data-stagger]'));

        staggerContainers.forEach((container) => {
            Array.from(container.children).forEach((child, index) => {
                child.style.setProperty('--stagger-i', String(Math.min(index, 8)));
            });
        });

        let revealObserver = null;

        const markVisible = (element) => {
            if (!element || element.classList.contains('is-visible')) {
                return;
            }
            element.classList.add('is-visible');
            if (revealObserver) {
                revealObserver.unobserve(element);
            }
        };

        const revealVisibleAndPassed = () => {
            if (reducedMotionMq.matches) {
                revealTargets.forEach((el) => markVisible(el));
                return;
            }

            const thresholdY = window.innerHeight * 0.96;
            revealTargets.forEach((el) => {
                if (el.classList.contains('is-visible') || el.closest('[hidden]')) {
                    return;
                }
                const rect = el.getBoundingClientRect();
                if (rect.height > 0 && rect.top <= thresholdY) {
                    markVisible(el);
                }
            });
        };

        if (!reducedMotionMq.matches && 'IntersectionObserver' in window && revealTargets.length > 0) {
            revealObserver = new IntersectionObserver(
                (entries) => {
                    for (const entry of entries) {
                        if (entry.isIntersecting) {
                            markVisible(entry.target);
                        }
                    }
                },
                { threshold: 0.08, rootMargin: '0px 0px -6% 0px' }
            );
        }

        revealVisibleAndPassed();

        if (revealObserver) {
            revealTargets.forEach((el) => {
                if (!el.classList.contains('is-visible')) {
                    revealObserver.observe(el);
                }
            });
        }

        // Scroll-linked active section spy
        const navIds = ['simulador', 'cronograma', 'laboratorio', 'ctf', 'glosario', 'equipo'];
        const navLinksById = new Map();
        const observedSections = [];

        navIds.forEach((id) => {
            const section = document.getElementById(id);
            const link = document.querySelector(`#site-nav a[href="#${id}"]`);
            if (section && link) {
                navLinksById.set(id, link);
                observedSections.push(section);
            }
        });

        const intersectingSectionIds = new Set();

        const setCurrentNav = (activeId) => {
            navLinksById.forEach((link, id) => {
                const isCurrent = id === activeId;
                link.classList.toggle('is-current', isCurrent);
                if (isCurrent) {
                    link.setAttribute('aria-current', 'location');
                } else {
                    link.removeAttribute('aria-current');
                }
            });
        };

        const homeSectionEl = document.getElementById('home');

        const updateActiveNavSection = () => {
            if (observedSections.length === 0) {
                return;
            }

            const nearBottom =
                window.scrollY + window.innerHeight >= document.documentElement.scrollHeight - 40;
            if (nearBottom && navLinksById.has('equipo')) {
                setCurrentNav('equipo');
                return;
            }

            if (intersectingSectionIds.size > 0) {
                let pickedId = null;
                for (const id of navIds) {
                    if (intersectingSectionIds.has(id)) {
                        pickedId = id;
                    }
                }
                if (pickedId) {
                    setCurrentNav(pickedId);
                    return;
                }
            }

            if (homeSectionEl && window.scrollY < Math.max(120, homeSectionEl.offsetHeight * 0.45)) {
                setCurrentNav(null);
                return;
            }

            if (window.scrollY <= 36 && navLinksById.has('simulador')) {
                setCurrentNav('simulador');
                return;
            }

            let fallbackId = observedSections[0].id;
            const probeY = window.innerHeight * 0.45;
            for (const section of observedSections) {
                if (section.getBoundingClientRect().top <= probeY) {
                    fallbackId = section.id;
                }
            }
            setCurrentNav(fallbackId);
        };

        if ('IntersectionObserver' in window && observedSections.length > 0) {
            const spyObserver = new IntersectionObserver(
                (entries) => {
                    for (const entry of entries) {
                        if (entry.isIntersecting) {
                            intersectingSectionIds.add(entry.target.id);
                        } else {
                            intersectingSectionIds.delete(entry.target.id);
                        }
                    }
                    updateActiveNavSection();
                },
                { rootMargin: '-28% 0px -55% 0px' }
            );

            observedSections.forEach((section) => spyObserver.observe(section));
        }

        const updateScrollProgress = () => {
            const maxScroll = document.documentElement.scrollHeight - window.innerHeight;
            const progress = maxScroll > 0 ? Math.min(1, Math.max(0, window.scrollY / maxScroll)) : 0;
            const pctText = `${String(Math.round(progress * 100)).padStart(2, '0')}%`;

            if (scrollTelemetryEl) {
                scrollTelemetryEl.textContent = pctText;
            }

            if (reducedMotionMq.matches) {
                rootEl.style.setProperty('--scroll-progress', '1');
                if (scrollProgressEl) {
                    scrollProgressEl.hidden = true;
                }
                return;
            }

            if (scrollProgressEl) {
                scrollProgressEl.hidden = false;
            }
            rootEl.style.setProperty('--scroll-progress', progress.toFixed(4));
        };

        const updateAsciiScrollDepth = () => {
            if (reducedMotionMq.matches || !asciiBgController || !asciiBgSectionEl) {
                return;
            }
            const rect = asciiBgSectionEl.getBoundingClientRect();
            const vh = Math.max(1, window.innerHeight);
            const norm = Math.min(1, Math.max(0, rect.top / vh));
            asciiBgController.setScrollLightOffset((0.5 - norm) * 0.24);
        };

        let scrollRafPending = false;
        const onScrollOrResize = () => {
            if (scrollRafPending) {
                return;
            }
            scrollRafPending = true;
            window.requestAnimationFrame(() => {
                scrollRafPending = false;
                updateScrollProgress();
                revealVisibleAndPassed();
                updateActiveNavSection();
                updateAsciiScrollDepth();
            });
        };

        window.addEventListener('scroll', onScrollOrResize, { passive: true });
        window.addEventListener('resize', onScrollOrResize, { passive: true });

        if (typeof reducedMotionMq.addEventListener === 'function') {
            reducedMotionMq.addEventListener('change', () => {
                rootEl.classList.toggle('js-motion', !reducedMotionMq.matches);
                if (reducedMotionMq.matches && asciiBgController) {
                    asciiBgController.setScrollLightOffset(0);
                }
                updateScrollProgress();
                revealVisibleAndPassed();
            });
        }

        updateScrollProgress();
        updateActiveNavSection();
        updateAsciiScrollDepth();

        return {
            refreshReveals: revealVisibleAndPassed
        };
    }

    function initCommandPalette(
        themeController,
        simController,
        glossaryController,
        scrollCraft
    ) {
        const dialog = document.getElementById('cmd-palette');
        const openBtn = document.getElementById('cmd-open-btn');
        const closeBtn = document.getElementById('cmd-close-btn');
        const searchInput = document.getElementById('cmd-search');
        const resultsEl = document.getElementById('cmd-results');

        if (!dialog || !searchInput || !resultsEl || typeof dialog.showModal !== 'function') {
            return;
        }

        const scrollBehavior = () => (reducedMotionMq.matches ? 'auto' : 'smooth');

        const jumpToSection = (sectionId) => {
            const target = document.getElementById(sectionId);
            if (target) {
                target.scrollIntoView({ behavior: scrollBehavior(), block: 'start' });
                if (scrollCraft && typeof scrollCraft.refreshReveals === 'function') {
                    window.requestAnimationFrame(() => scrollCraft.refreshReveals());
                }
            }
        };

        const commandItems = [
            { label: 'Ir a Simulador', kind: 'Sección', keywords: 'simulador purple team', run: () => jumpToSection('simulador') },
            { label: 'Ir a Jornadas', kind: 'Sección', keywords: 'cronograma dias', run: () => jumpToSection('cronograma') },
            { label: 'Ir a Laboratorio', kind: 'Sección', keywords: 'repo manual github codespaces', run: () => jumpToSection('laboratorio') },
            { label: 'Ir a CTF', kind: 'Sección', keywords: 'competencia flags bitacora', run: () => jumpToSection('ctf') },
            { label: 'Ir a Glosario', kind: 'Sección', keywords: 'terminos recursos', run: () => jumpToSection('glosario') },
            { label: 'Ir a Equipo', kind: 'Sección', keywords: 'unsl docentes ayudantes', run: () => jumpToSection('equipo') },

            { label: 'Tema: Tokyo Night', kind: 'Tema', keywords: 'tokyo-night theme', run: () => themeController && themeController.applyTheme('tokyo-night', true) },
            { label: 'Tema: Gruvbox', kind: 'Tema', keywords: 'gruvbox theme', run: () => themeController && themeController.applyTheme('gruvbox', true) },
            { label: 'Tema: Nord', kind: 'Tema', keywords: 'nord theme', run: () => themeController && themeController.applyTheme('nord', true) },
            { label: 'Tema: Kanagawa', kind: 'Tema', keywords: 'kanagawa theme', run: () => themeController && themeController.applyTheme('kanagawa', true) },
            { label: 'Tema: Matte Black', kind: 'Tema', keywords: 'matte-black theme', run: () => themeController && themeController.applyTheme('matte-black', true) },

            {
                label: 'Módulo: CWE-22 Path Traversal',
                kind: 'Simulador',
                keywords: 'cwe22 filecontroller archivos',
                run: () => {
                    if (simController) simController.selectModule('cwe22');
                    jumpToSection('sim-stage');
                }
            },
            {
                label: 'Módulo: CWE-89 SQL Injection',
                kind: 'Simulador',
                keywords: 'cwe89 sqli usercontroller',
                run: () => {
                    if (simController) simController.selectModule('cwe89');
                    jumpToSection('sim-stage');
                }
            },
            {
                label: 'Módulo: CWE-79 Cross-Site Scripting',
                kind: 'Simulador',
                keywords: 'cwe79 xss profilecontroller',
                run: () => {
                    if (simController) simController.selectModule('cwe79');
                    jumpToSection('sim-stage');
                }
            },
            {
                label: 'Modo Red Team (Atacar)',
                kind: 'Simulador',
                keywords: 'red atacar exploit',
                run: () => {
                    if (simController) simController.setMode('red');
                    jumpToSection('sim-stage');
                }
            },
            {
                label: 'Modo Blue Team (Mitigar)',
                kind: 'Simulador',
                keywords: 'blue mitigar defensa java',
                run: () => {
                    if (simController) simController.setMode('blue');
                    jumpToSection('sim-stage');
                }
            }
        ];

        const glossaryElements = Array.from(document.querySelectorAll('#glossary-list .glossary-item'));
        glossaryElements.forEach((item) => {
            const dt = item.querySelector('dt');
            const termTitle = (dt && dt.textContent.trim()) || item.dataset.term || '';
            if (!termTitle) {
                return;
            }
            commandItems.push({
                label: `Glosario: ${termTitle}`,
                kind: 'Glosario',
                keywords: `${termTitle} ${item.dataset.term || ''}`,
                run: () => {
                    if (glossaryController && typeof glossaryController.filterTerm === 'function') {
                        glossaryController.filterTerm(termTitle);
                    }
                    jumpToSection('glosario');
                }
            });
        });

        const indexedCommands = commandItems.map((item) => ({
            ...item,
            searchBlob: normalizeForSearch(`${item.label} ${item.kind} ${item.keywords || ''}`)
        }));

        let filteredItems = indexedCommands;
        let selectedIndex = 0;

        const executeItem = (item) => {
            if (!item) {
                return;
            }
            dialog.close();
            item.run();
        };

        const updateSelectionHighlight = () => {
            const options = Array.from(resultsEl.querySelectorAll('.cmd-item'));
            options.forEach((opt, idx) => {
                const isSel = idx === selectedIndex;
                opt.classList.toggle('is-selected', isSel);
                opt.setAttribute('aria-selected', String(isSel));
                if (isSel) {
                    opt.scrollIntoView({ block: 'nearest' });
                }
            });
        };

        const renderResults = () => {
            if (filteredItems.length === 0) {
                const emptyLi = document.createElement('li');
                emptyLi.className = 'cmd-empty';
                emptyLi.textContent = 'Sin resultados para tu búsqueda.';
                resultsEl.replaceChildren(emptyLi);
                return;
            }

            const nodes = filteredItems.map((item, idx) => {
                const li = document.createElement('li');
                li.className = idx === selectedIndex ? 'cmd-item is-selected' : 'cmd-item';
                li.setAttribute('role', 'option');
                li.setAttribute('aria-selected', String(idx === selectedIndex));

                const labelSpan = document.createElement('span');
                labelSpan.className = 'cmd-item-label';
                labelSpan.textContent = item.label;

                const kindSpan = document.createElement('span');
                kindSpan.className = 'cmd-item-kind';
                kindSpan.textContent = item.kind;

                li.appendChild(labelSpan);
                li.appendChild(kindSpan);

                li.addEventListener('click', () => {
                    executeItem(item);
                });

                return li;
            });

            resultsEl.replaceChildren(...nodes);
        };

        const applyPaletteFilter = () => {
            const query = normalizeForSearch(searchInput.value);
            filteredItems =
                query === ''
                    ? indexedCommands
                    : indexedCommands.filter((item) => item.searchBlob.includes(query));
            selectedIndex = 0;
            renderResults();
        };

        const openPalette = () => {
            if (dialog.open) {
                return;
            }
            searchInput.value = '';
            applyPaletteFilter();
            dialog.showModal();
            searchInput.focus();
        };

        if (openBtn) {
            openBtn.addEventListener('click', openPalette);
        }

        if (closeBtn) {
            closeBtn.addEventListener('click', () => {
                dialog.close();
            });
        }

        dialog.addEventListener('click', (event) => {
            if (event.target === dialog) {
                dialog.close();
            }
        });

        searchInput.addEventListener('input', applyPaletteFilter);
        searchInput.addEventListener('search', applyPaletteFilter);

        dialog.addEventListener('keydown', (event) => {
            if (filteredItems.length === 0) {
                return;
            }

            if (event.key === 'ArrowDown') {
                event.preventDefault();
                selectedIndex = (selectedIndex + 1) % filteredItems.length;
                updateSelectionHighlight();
                return;
            }

            if (event.key === 'ArrowUp') {
                event.preventDefault();
                selectedIndex = (selectedIndex - 1 + filteredItems.length) % filteredItems.length;
                updateSelectionHighlight();
                return;
            }

            if (event.key === 'Enter') {
                event.preventDefault();
                executeItem(filteredItems[selectedIndex]);
            }
        });

        document.addEventListener('keydown', (event) => {
            if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
                event.preventDefault();
                if (dialog.open) {
                    dialog.close();
                } else {
                    openPalette();
                }
            }
        });
    }

    function initOmarchyField() {
        const homeSection = document.getElementById('home');
        const canvas = document.getElementById('omarchy-field');
        if (!homeSection || !canvas) {
            return null;
        }

        const ctx = canvas.getContext('2d');
        if (!ctx) {
            return null;
        }

        const CELL_SIZE = 11;
        const CELL_GAP = 2;
        const STEP = CELL_SIZE + CELL_GAP;

        let width = 0;
        let height = 0;
        let gridSignature = '';
        let cols = 0;
        let rows = 0;
        let cells = [];
        let rafId = null;
        let isInView = true;
        let tokens = readThemeTokens();
        const heroBoxEl = homeSection.querySelector('.hero-omarchy');

        const pointer = {
            x: 0,
            y: 0,
            active: false
        };

        const hash2d = (x, y) => {
            const h = Math.sin(x * 127.1 + y * 311.7) * 43758.5453123;
            return h - Math.floor(h);
        };

        const buildGrid = () => {
            const rect = homeSection.getBoundingClientRect();
            const nextW = Math.max(0, Math.floor(rect.width));
            const nextH = Math.max(0, Math.floor(rect.height));
            if (nextW === 0 || nextH === 0) {
                return false;
            }

            const dpr = Math.min(window.devicePixelRatio || 1, 2);
            const targetW = Math.round(nextW * dpr);
            const targetH = Math.round(nextH * dpr);
            if (canvas.width !== targetW || canvas.height !== targetH) {
                canvas.width = targetW;
                canvas.height = targetH;
            }
            ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

            let clearLeft = nextW * 0.2;
            let clearRight = nextW * 0.8;
            let clearTop = Math.max(76, nextH * 0.25);
            let clearBottom = nextH * 0.75;

            if (heroBoxEl) {
                const heroRect = heroBoxEl.getBoundingClientRect();
                const padX = Math.max(18, Math.min(48, nextW * 0.05));
                const padY = 28;
                clearLeft = heroRect.left - rect.left - padX;
                clearRight = heroRect.right - rect.left + padX;
                clearTop = heroRect.top - rect.top - padY;
                clearBottom = heroRect.bottom - rect.top + padY;
            }

            const nextSignature = `${nextW}x${nextH}:${Math.round(clearLeft)}:${Math.round(clearTop)}:${Math.round(clearRight)}:${Math.round(clearBottom)}`;
            if (nextSignature === gridSignature && cells.length > 0) {
                return true;
            }

            width = nextW;
            height = nextH;
            gridSignature = nextSignature;
            cols = Math.ceil(width / STEP);
            rows = Math.ceil(height / STEP);
            cells = [];

            const headerClearY = 68;

            for (let r = 0; r < rows; r += 1) {
                const py = r * STEP;
                const cy = py + CELL_SIZE * 0.5;
                for (let c = 0; c < cols; c += 1) {
                    const px = c * STEP;
                    const cx = px + CELL_SIZE * 0.5;

                    const n1 = hash2d(c, r);
                    const n2 = hash2d(c + 97, r + 53);

                    const inHeaderZone = cy < headerClearY;
                    const outX = Math.max(0, clearLeft - cx, cx - clearRight);
                    const outY = Math.max(0, clearTop - cy, cy - clearBottom);
                    const boxDist = Math.hypot(outX, outY);
                    const canGlow = !inHeaderZone && boxDist > 0;

                    let baseLevel = 0;
                    if (canGlow && boxDist + (n1 - 0.5) * 28 > 14) {
                        const edgeFactor = Math.min(1, Math.max(0, boxDist / 140));
                        const densityThreshold = 0.24 + edgeFactor * 0.52;
                        if (n2 < densityThreshold) {
                            if (n1 > 0.8 - edgeFactor * 0.24) {
                                baseLevel = 3;
                            } else if (n1 > 0.46 - edgeFactor * 0.14) {
                                baseLevel = 2;
                            } else {
                                baseLevel = 1;
                            }
                        }
                    }

                    cells.push({
                        x: px,
                        y: py,
                        baseLevel,
                        canGlow,
                        energy: 0,
                        phase: n2 * Math.PI * 2
                    });
                }
            }

            return true;
        };

        const renderField = (timestamp = 0) => {
            if (!buildGrid()) {
                return;
            }

            ctx.fillStyle = tokens.fieldBg;
            ctx.fillRect(0, 0, width, height);

            const t = timestamp * 0.001;
            const radius = 128;
            const radiusSq = radius * radius;
            let hasActiveEnergy = false;

            for (let i = 0; i < cells.length; i += 1) {
                const cell = cells[i];

                if (!reducedMotionMq.matches) {
                    if (pointer.active && cell.canGlow) {
                        const cx = cell.x + CELL_SIZE * 0.5;
                        const cy = cell.y + CELL_SIZE * 0.5;
                        const dx = cx - pointer.x;
                        const dy = cy - pointer.y;
                        const dSq = dx * dx + dy * dy;
                        if (dSq < radiusSq) {
                            const proximity = 1 - Math.sqrt(dSq) / radius;
                            const boost = cell.baseLevel > 0 ? proximity : proximity * 0.55;
                            if (boost > cell.energy) {
                                cell.energy = boost;
                            }
                        }
                    }

                    if (cell.energy > 0) {
                        hasActiveEnergy = true;
                        cell.energy = Math.max(0, cell.energy - 0.03);
                    }
                }

                if (cell.baseLevel === 0 && cell.energy <= 0.04) {
                    continue;
                }

                let color = tokens.fieldDim;
                if (cell.energy > 0.65) {
                    color = tokens.fieldCrest;
                } else if (cell.energy > 0.22) {
                    color = tokens.fieldHover;
                } else if (cell.baseLevel === 3) {
                    color = tokens.fieldLit;
                } else if (cell.baseLevel === 2) {
                    color = tokens.fieldMid;
                } else if (
                    !reducedMotionMq.matches &&
                    cell.baseLevel > 0 &&
                    Math.sin(t * 1.15 + cell.phase) > 0.965
                ) {
                    color = tokens.fieldLit;
                }

                ctx.fillStyle = color;
                ctx.fillRect(cell.x, cell.y, CELL_SIZE, CELL_SIZE);
            }

            return hasActiveEnergy;
        };

        const stopLoop = () => {
            if (rafId !== null) {
                window.cancelAnimationFrame(rafId);
                rafId = null;
            }
        };

        const step = (timestamp) => {
            if (document.hidden || !isInView || reducedMotionMq.matches) {
                rafId = null;
                return;
            }
            renderField(timestamp);
            rafId = window.requestAnimationFrame(step);
        };

        const startLoop = () => {
            if (reducedMotionMq.matches) {
                stopLoop();
                renderField(0);
                return;
            }
            if (document.hidden || !isInView || rafId !== null) {
                return;
            }
            rafId = window.requestAnimationFrame(step);
        };

        const onPointerMove = (event) => {
            if (reducedMotionMq.matches) {
                return;
            }
            const rect = homeSection.getBoundingClientRect();
            pointer.x = event.clientX - rect.left;
            pointer.y = event.clientY - rect.top;
            pointer.active = true;
        };

        const onPointerLeave = () => {
            pointer.active = false;
        };

        homeSection.addEventListener('pointermove', onPointerMove, { passive: true });
        homeSection.addEventListener('pointerleave', onPointerLeave, { passive: true });

        let viewObserver = null;
        if ('IntersectionObserver' in window) {
            viewObserver = new IntersectionObserver(
                (entries) => {
                    for (const entry of entries) {
                        isInView = entry.isIntersecting;
                        if (isInView) {
                            startLoop();
                        } else {
                            stopLoop();
                        }
                    }
                },
                { threshold: 0 }
            );
            viewObserver.observe(homeSection);
        }

        let resizeObserver = null;
        if ('ResizeObserver' in window) {
            resizeObserver = new ResizeObserver(() => {
                renderField(performance.now());
            });
            resizeObserver.observe(homeSection);
        }

        const handleVisibility = () => {
            if (document.hidden) {
                stopLoop();
            } else {
                startLoop();
            }
        };

        const handleReducedMotion = () => {
            if (reducedMotionMq.matches) {
                stopLoop();
                cells.forEach((cell) => {
                    cell.energy = 0;
                });
                renderField(0);
            } else {
                startLoop();
            }
        };

        document.addEventListener('visibilitychange', handleVisibility);
        if (typeof reducedMotionMq.addEventListener === 'function') {
            reducedMotionMq.addEventListener('change', handleReducedMotion);
        }

        window.addEventListener('beforeunload', () => {
            stopLoop();
            if (viewObserver) {
                viewObserver.disconnect();
            }
            if (resizeObserver) {
                resizeObserver.disconnect();
            }
            homeSection.removeEventListener('pointermove', onPointerMove);
            homeSection.removeEventListener('pointerleave', onPointerLeave);
            document.removeEventListener('visibilitychange', handleVisibility);
        });

        if (document.fonts && document.fonts.ready) {
            document.fonts.ready.then(() => {
                renderField(performance.now());
            });
        }

        renderField(0);
        startLoop();

        return {
            refreshTheme() {
                tokens = readThemeTokens();
                renderField(performance.now());
            }
        };
    }

    initHeaderScrollState();
    initMobileNav();
    initClipboardButtons();
    const indicatorsController = initSlidingIndicators();
    const omarchyFieldController = initOmarchyField();
    const asciiBgController = initAsciiBg(document.getElementById('sim-stage'));
    const themeController = initThemeSwitcher(asciiBgController, omarchyFieldController);
    const simController = initSimulator(asciiBgController, indicatorsController);
    initHackerShell(simController, themeController);
    const scrollCraft = initScrollCraft(asciiBgController);
    initTablistGroup(
        '.day-tabs',
        '.day-tab[data-day]',
        (tab) => `panel-${tab.dataset.day}`,
        scrollCraft.refreshReveals,
        indicatorsController
    );
    const glossaryController = initGlossaryFilter();
    initCommandPalette(
        themeController,
        simController,
        glossaryController,
        scrollCraft
    );
});
