package edu.unsl.ciberlab.controller;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.*;

/**
 * Controlador de cuestionarios formativos para los 3 módulos del taller.
 */
@RestController
@RequestMapping("/api/quiz")
public class QuizController {

    public record QuizQuestion(
            String id,
            String prompt,
            List<String> options,
            int correctIndex,
            String explanation
    ) {}

    private static final Map<String, List<QuizQuestion>> QUIZZES = Map.of(
            "m1", List.of(
                    new QuizQuestion(
                            "m1-q1",
                            "¿Por qué falla una lista negra simple que solo elimina '../' una vez (replace(\"../\", \"\"))?",
                            List.of(
                                    "Porque el sistema operativo solo acepta rutas absolutas",
                                    "Porque secuencias anidadas como '....//' vuelven a formar '../' tras un único reemplazo",
                                    "Porque Java no soporta expresiones regulares en Strings"
                            ),
                            1,
                            "Un filtro de reemplazo único puede evadirse con '....//'. La defensa robusta normaliza primero la ruta canónica y valida startsWith(baseDir) o usa una lista blanca."
                    ),
                    new QuizQuestion(
                            "m1-q2",
                            "¿Cuál es la combinación estándar en Java NIO para contener Path Traversal (CWE-22)?",
                            List.of(
                                    "baseDir.resolve(input).normalize() seguido de targetPath.startsWith(baseDir)",
                                    "new File(baseDir, input).getName()",
                                    "Verificar únicamente que el nombre termine en .txt"
                            ),
                            0,
                            "Normalizar la ruta absoluta y verificar que comience estrictamente con el directorio base canónico impide cualquier escape."
                    )
            ),
            "m2", List.of(
                    new QuizQuestion(
                            "m2-q1",
                            "¿Por qué PreparedStatement neutraliza la inyección SQL (CWE-89)?",
                            List.of(
                                    "Porque escapa automáticamente las etiquetas HTML",
                                    "Porque separa el plano sintáctico de la consulta compilada de los datos enviados en placeholders '?'",
                                    "Porque cifra la base de datos en memoria"
                            ),
                            1,
                            "El motor SQL compila la estructura antes de recibir los valores; una comilla o un ' OR '1'='1 se evalúa como texto literal."
                    ),
                    new QuizQuestion(
                            "m2-q2",
                            "En una inyección UNION-Based, ¿qué condición debe cumplirse entre la consulta original y el SELECT inyectado?",
                            List.of(
                                    "Deben tener exactamente el mismo número de columnas y tipos compatibles",
                                    "Ambas consultas deben apuntar a la misma tabla",
                                    "El usuario de BD debe ser administrador"
                            ),
                            0,
                            "SQL exige igual cantidad de columnas y compatibilidad de tipos para unir dos conjuntos de resultados con UNION."
                    )
            ),
            "m3", List.of(
                    new QuizQuestion(
                            "m3-q1",
                            "¿Cuál es la diferencia principal entre XSS Reflejado y XSS Almacenado?",
                            List.of(
                                    "El XSS Reflejado se ejecuta directamente desde una solicitud y el Almacenado queda guardado en el servidor.",
                                    "El XSS Reflejado afecta únicamente al administrador y el Almacenado a todos los usuarios.",
                                    "El XSS Reflejado modifica la base de datos y el Almacenado modifica el navegador."
                            ),
                            0,
                            "Al guardarse en BD o archivos del servidor, cualquier docente o alumno que consulte el perfil recibe el payload sin necesidad de un enlace manipulado."
                    ),
                    new QuizQuestion(
                            "m3-q2",
                            "¿Qué aporta la cabecera Content-Security-Policy (CSP) frente a XSS (CWE-79)?",
                            List.of(
                                    "Reemplaza la necesidad de escapar entradas en el backend",
                                    "Actúa como defensa en profundidad restringiendo qué scripts puede ejecutar el navegador",
                                    "Evita que el usuario envíe formularios POST"
                            ),
                            1,
                            "La defensa primaria es el escape contextual (Encode.forHtml / textContent) y CSP agrega una segunda barrera en el navegador."
                    )
            )
    );

    @GetMapping("/{moduleId}")
    public ResponseEntity<Map<String, Object>> getQuiz(@PathVariable String moduleId) {
        List<QuizQuestion> questions = QUIZZES.get(moduleId);
        if (questions == null) {
            return ResponseEntity.notFound().build();
        }
        List<Map<String, Object>> sanitized = new ArrayList<>();
        for (QuizQuestion q : questions) {
            sanitized.add(Map.of(
                    "id", q.id(),
                    "prompt", q.prompt(),
                    "options", q.options()
            ));
        }
        return ResponseEntity.ok(Map.of("moduleId", moduleId, "questions", sanitized));
    }

    @PostMapping("/submit")
    public ResponseEntity<Map<String, Object>> submitQuiz(@RequestBody Map<String, Object> payload) {
        String moduleId = String.valueOf(payload.getOrDefault("moduleId", ""));
        List<QuizQuestion> questions = QUIZZES.get(moduleId);
        if (questions == null) {
            return ResponseEntity.badRequest().body(Map.of("error", "Módulo de cuestionario inválido."));
        }

        @SuppressWarnings("unchecked")
        Map<String, Object> answers = (Map<String, Object>) payload.getOrDefault("answers", Map.of());
        int correctCount = 0;
        List<Map<String, Object>> feedback = new ArrayList<>();

        for (QuizQuestion q : questions) {
            int chosen = -1;
            if (answers.containsKey(q.id()) && answers.get(q.id()) != null) {
                try {
                    chosen = Integer.parseInt(String.valueOf(answers.get(q.id())));
                } catch (NumberFormatException ignored) {}
            }
            boolean isCorrect = chosen == q.correctIndex();
            if (isCorrect) correctCount++;

            feedback.add(Map.of(
                    "id", q.id(),
                    "correct", isCorrect,
                    "explanation", q.explanation()
            ));
        }

        return ResponseEntity.ok(Map.of(
                "moduleId", moduleId,
                "passed", correctCount == questions.size(),
                "score", correctCount,
                "total", questions.size(),
                "feedback", feedback
        ));
    }
}
