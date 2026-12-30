import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import analyzer.EmailAnalyzer;
import analyzer.MessageAnalyzer;
import analyzer.URLAnalyzer;
import model.AnalysisResult;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
import java.util.Map;

public class ScamShieldAPI {

    private static final int PORT = 8080;
    private static final Path FRONTEND_DIR =
            Paths.get("ScamShield-ML", "fronted").toAbsolutePath().normalize();

    private static final Map<String, String> MIME_TYPES = Map.of(
            ".html", "text/html; charset=UTF-8",
            ".css", "text/css; charset=UTF-8",
            ".js", "application/javascript; charset=UTF-8",
            ".json", "application/json; charset=UTF-8",
            ".svg", "image/svg+xml",
            ".png", "image/png",
            ".ico", "image/x-icon"
    );

    public static void main(String[] args) throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress(PORT), 0);

        server.createContext("/api/health", ScamShieldAPI::handleHealth);
        server.createContext("/api/analyze-url", ScamShieldAPI::handleAnalyzeUrl);
        server.createContext("/api/analyze-message", ScamShieldAPI::handleAnalyzeMessage);
        server.createContext("/api/analyze-email", ScamShieldAPI::handleAnalyzeEmail);
        server.createContext("/", ScamShieldAPI::handleStaticFile);

        server.start();

        System.out.println("ScamShield API is running!");
        System.out.println("Dashboard: http://localhost:" + PORT + "/");
        System.out.println("Health:    http://localhost:" + PORT + "/api/health");
        System.out.println("URL API:   http://localhost:" + PORT + "/api/analyze-url");
        System.out.println("Msg API:   http://localhost:" + PORT + "/api/analyze-message");
        System.out.println("Email API: http://localhost:" + PORT + "/api/analyze-email");
    }

    private static void handleHealth(HttpExchange exchange) throws IOException {
        addCorsHeaders(exchange);

        if ("OPTIONS".equals(exchange.getRequestMethod())) {
            exchange.sendResponseHeaders(204, -1);
            return;
        }

        if (!"GET".equals(exchange.getRequestMethod())) {
            sendJson(exchange, 405, "{\"error\":\"Only GET requests are allowed\"}");
            return;
        }

        boolean vtConfigured = isEnvSet("VIRUSTOTAL_API_KEY");
        String json = "{"
                + "\"status\":\"ok\","
                + "\"service\":\"ScamShield API\","
                + "\"virusTotalConfigured\":" + vtConfigured + ","
                + "\"endpoints\":[\"/api/health\",\"/api/analyze-url\",\"/api/analyze-message\",\"/api/analyze-email\"]"
                + "}";
        sendJson(exchange, 200, json);
    }

    private static void handleAnalyzeUrl(HttpExchange exchange) throws IOException {
        if (!preparePostRequest(exchange)) {
            return;
        }

        try {
            String requestBody = readRequestBody(exchange);
            String url = extractJsonField(requestBody, "url");

            if (url == null || url.trim().isEmpty()) {
                sendJson(exchange, 400, "{\"error\":\"Please provide a URL.\"}");
                return;
            }

            AnalysisResult result = URLAnalyzer.analyze(url.trim());
            sendJson(exchange, 200, createJsonResponse("url", result));

        } catch (Exception e) {
            e.printStackTrace();
            sendJson(exchange, 500, "{\"error\":\"URL analysis failed.\"}");
        }
    }

    private static void handleAnalyzeMessage(HttpExchange exchange) throws IOException {
        if (!preparePostRequest(exchange)) {
            return;
        }

        try {
            String requestBody = readRequestBody(exchange);
            String message = extractJsonField(requestBody, "message");

            if (message == null || message.trim().isEmpty()) {
                sendJson(exchange, 400, "{\"error\":\"Please provide a message to analyze.\"}");
                return;
            }

            AnalysisResult result = MessageAnalyzer.analyze(message.trim());
            sendJson(exchange, 200, createJsonResponse("message", result));

        } catch (Exception e) {
            e.printStackTrace();
            sendJson(exchange, 500, "{\"error\":\"Message analysis failed.\"}");
        }
    }

    private static void handleAnalyzeEmail(HttpExchange exchange) throws IOException {
        if (!preparePostRequest(exchange)) {
            return;
        }

        try {
            String requestBody = readRequestBody(exchange);
            String sender = extractJsonField(requestBody, "sender");
            String subject = extractJsonField(requestBody, "subject");
            String body = extractJsonField(requestBody, "body");

            String safeSender = sender == null ? "" : sender.trim();
            String safeSubject = subject == null ? "" : subject.trim();
            String safeBody = body == null ? "" : body.trim();

            if (safeSender.isEmpty() && safeSubject.isEmpty() && safeBody.isEmpty()) {
                sendJson(exchange, 400, "{\"error\":\"Please provide at least a sender, subject, or email body.\"}");
                return;
            }

            AnalysisResult result = EmailAnalyzer.analyze(safeSender, safeSubject, safeBody);
            sendJson(exchange, 200, createJsonResponse("email", result));

        } catch (Exception e) {
            e.printStackTrace();
            sendJson(exchange, 500, "{\"error\":\"Email analysis failed.\"}");
        }
    }

    private static void handleStaticFile(HttpExchange exchange) throws IOException {
        String method = exchange.getRequestMethod();
        if (!"GET".equals(method) && !"HEAD".equals(method)) {
            sendJson(exchange, 405, "{\"error\":\"Method not allowed\"}");
            return;
        }

        String rawPath = exchange.getRequestURI().getPath();
        if (rawPath == null || rawPath.equals("/") || rawPath.isEmpty()) {
            rawPath = "/index.html";
        }

        // Prevent accidental API fallthrough
        if (rawPath.startsWith("/api/")) {
            sendJson(exchange, 404, "{\"error\":\"API endpoint not found\"}");
            return;
        }

        String relative = rawPath.startsWith("/") ? rawPath.substring(1) : rawPath;
        Path resolved = FRONTEND_DIR.resolve(relative).normalize();

        if (!resolved.startsWith(FRONTEND_DIR) || !Files.isRegularFile(resolved)) {
            sendPlainText(exchange, 404, "404 Not Found");
            return;
        }

        String fileName = resolved.getFileName().toString().toLowerCase();
        String contentType = "application/octet-stream";
        int dotIndex = fileName.lastIndexOf('.');
        if (dotIndex != -1) {
            String ext = fileName.substring(dotIndex);
            contentType = MIME_TYPES.getOrDefault(ext, contentType);
        }

        byte[] content = Files.readAllBytes(resolved);
        exchange.getResponseHeaders().set("Content-Type", contentType);
        exchange.getResponseHeaders().set("Cache-Control", "no-cache");

        if ("HEAD".equals(method)) {
            exchange.sendResponseHeaders(200, -1);
            return;
        }

        exchange.sendResponseHeaders(200, content.length);
        try (OutputStream output = exchange.getResponseBody()) {
            output.write(content);
        }
    }

    private static boolean preparePostRequest(HttpExchange exchange) throws IOException {
        addCorsHeaders(exchange);

        if ("OPTIONS".equals(exchange.getRequestMethod())) {
            exchange.sendResponseHeaders(204, -1);
            return false;
        }

        if (!"POST".equals(exchange.getRequestMethod())) {
            sendJson(exchange, 405, "{\"error\":\"Only POST requests are allowed\"}");
            return false;
        }

        return true;
    }

    private static String readRequestBody(HttpExchange exchange) throws IOException {
        try (InputStream input = exchange.getRequestBody()) {
            return new String(input.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    private static void addCorsHeaders(HttpExchange exchange) {
        exchange.getResponseHeaders().set("Access-Control-Allow-Origin", "*");
        exchange.getResponseHeaders().set("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
        exchange.getResponseHeaders().set("Access-Control-Allow-Headers", "Content-Type");
    }

    private static void sendJson(HttpExchange exchange, int status, String response) throws IOException {
        byte[] bytes = response.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json; charset=UTF-8");
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream output = exchange.getResponseBody()) {
            output.write(bytes);
        }
    }

    private static void sendPlainText(HttpExchange exchange, int status, String response) throws IOException {
        byte[] bytes = response.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "text/plain; charset=UTF-8");
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream output = exchange.getResponseBody()) {
            output.write(bytes);
        }
    }

    private static boolean isEnvSet(String name) {
        String value = System.getenv(name);
        return value != null && !value.trim().isEmpty();
    }

    private static String extractJsonField(String json, String fieldName) {
        if (json == null || json.isEmpty()) {
            return null;
        }

        String key = "\"" + fieldName + "\"";
        int searchFrom = 0;

        while (searchFrom < json.length()) {
            int keyPos = json.indexOf(key, searchFrom);
            if (keyPos == -1) {
                return null;
            }

            int idx = keyPos + key.length();
            while (idx < json.length() && Character.isWhitespace(json.charAt(idx))) {
                idx++;
            }

            if (idx >= json.length() || json.charAt(idx) != ':') {
                searchFrom = keyPos + key.length();
                continue;
            }

            idx++;
            while (idx < json.length() && Character.isWhitespace(json.charAt(idx))) {
                idx++;
            }

            if (idx >= json.length()) {
                return null;
            }

            if (json.charAt(idx) != '"') {
                return null;
            }

            return parseJsonString(json, idx + 1);
        }

        return null;
    }

    private static String parseJsonString(String json, int start) {
        StringBuilder value = new StringBuilder();
        boolean escaped = false;

        for (int i = start; i < json.length(); i++) {
            char c = json.charAt(i);

            if (escaped) {
                switch (c) {
                    case '"': value.append('"'); break;
                    case '\\': value.append('\\'); break;
                    case '/': value.append('/'); break;
                    case 'n': value.append('\n'); break;
                    case 'r': value.append('\r'); break;
                    case 't': value.append('\t'); break;
                    case 'b': value.append('\b'); break;
                    case 'f': value.append('\f'); break;
                    case 'u':
                        if (i + 4 < json.length()) {
                            String hex = json.substring(i + 1, i + 5);
                            try {
                                value.append((char) Integer.parseInt(hex, 16));
                                i += 4;
                            } catch (NumberFormatException ignored) {
                                value.append("\\u").append(hex);
                                i += 4;
                            }
                        } else {
                            value.append('u');
                        }
                        break;
                    default: value.append(c);
                }
                escaped = false;
            } else if (c == '\\') {
                escaped = true;
            } else if (c == '"') {
                return value.toString();
            } else {
                value.append(c);
            }
        }

        return null;
    }

    private static String createJsonResponse(String type, AnalysisResult result) {
        StringBuilder json = new StringBuilder();

        json.append("{");
        json.append("\"type\":\"").append(escapeJson(type)).append("\",");
        json.append("\"riskScore\":").append(result.getRiskScore()).append(",");
        json.append("\"classification\":\"")
                .append(escapeJson(result.getClassification())).append("\",");
        json.append("\"indicators\":[");

        List<String> indicators = result.getIndicators();
        for (int i = 0; i < indicators.size(); i++) {
            if (i > 0) {
                json.append(",");
            }
            json.append("\"").append(escapeJson(indicators.get(i))).append("\"");
        }

        json.append("],");
        json.append("\"recommendation\":\"")
                .append(escapeJson(result.getRecommendation())).append("\",");
        json.append("\"mlPrediction\":\"")
                .append(escapeJson(result.getMlPrediction())).append("\",");
        json.append("\"mlProbability\":").append(result.getMlProbability());
        json.append("}");

        return json.toString();
    }

    private static String escapeJson(String value) {
        if (value == null) {
            return "";
        }

        StringBuilder escaped = new StringBuilder(value.length());
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '\\': escaped.append("\\\\"); break;
                case '"': escaped.append("\\\""); break;
                case '\n': escaped.append("\\n"); break;
                case '\r': escaped.append("\\r"); break;
                case '\t': escaped.append("\\t"); break;
                case '\b': escaped.append("\\b"); break;
                case '\f': escaped.append("\\f"); break;
                default:
                    if (c < 0x20) {
                        escaped.append(String.format("\\u%04x", (int) c));
                    } else {
                        escaped.append(c);
                    }
            }
        }
        return escaped.toString();
    }
}
