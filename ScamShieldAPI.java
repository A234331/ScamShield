
import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpExchange;

import analyzer.URLAnalyzer;
import model.AnalysisResult;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;

public class ScamShieldAPI {

    public static void main(String[] args) throws IOException {

        HttpServer server = HttpServer.create(
                new InetSocketAddress(8080), 0
        );

        server.createContext("/api/analyze-url", exchange -> {

            addCorsHeaders(exchange);

            if (exchange.getRequestMethod().equals("OPTIONS")) {
                exchange.sendResponseHeaders(204, -1);
                return;
            }

            if (!exchange.getRequestMethod().equals("POST")) {
                sendResponse(exchange, 405,
                        "{\"error\":\"Only POST requests are allowed\"}");
                return;
            }

            try {
                String requestBody;

                try (InputStream input = exchange.getRequestBody()) {
                    requestBody = new String(
                            input.readAllBytes(),
                            StandardCharsets.UTF_8
                    );
                }

                String url = extractUrl(requestBody);

                if (url == null || url.trim().isEmpty()) {
                    sendResponse(exchange, 400,
                            "{\"error\":\"Please provide a URL\"}");
                    return;
                }

                // Call your existing URL analyzer
                AnalysisResult result = URLAnalyzer.analyze(url);

                // Convert the result into JSON
                String json = createJsonResponse(result);

                sendResponse(exchange, 200, json);

            } catch (Exception e) {
                e.printStackTrace();

                sendResponse(exchange, 500,
                        "{\"error\":\"URL analysis failed\"}");
            }
        });

        server.start();

        System.out.println("ScamShield API is running!");
        System.out.println("URL: http://localhost:8080/api/analyze-url");
    }

    private static void addCorsHeaders(HttpExchange exchange) {

        exchange.getResponseHeaders().set(
                "Access-Control-Allow-Origin", "*"
        );

        exchange.getResponseHeaders().set(
                "Access-Control-Allow-Methods", "POST, OPTIONS"
        );

        exchange.getResponseHeaders().set(
                "Access-Control-Allow-Headers", "Content-Type"
        );
    }

    private static void sendResponse(
            HttpExchange exchange,
            int status,
            String response
    ) throws IOException {

        byte[] bytes = response.getBytes(StandardCharsets.UTF_8);

        exchange.getResponseHeaders().set(
                "Content-Type", "application/json; charset=UTF-8"
        );

        exchange.sendResponseHeaders(status, bytes.length);

        try (OutputStream output = exchange.getResponseBody()) {
            output.write(bytes);
        }
    }

    private static String extractUrl(String json) {

        String key = "\"url\"";
        int keyPosition = json.indexOf(key);

        if (keyPosition == -1) {
            return null;
        }

        int colon = json.indexOf(':', keyPosition + key.length());

        if (colon == -1) {
            return null;
        }

        int start = json.indexOf('"', colon + 1);

        if (start == -1) {
            return null;
        }

        StringBuilder value = new StringBuilder();
        boolean escaped = false;

        for (int i = start + 1; i < json.length(); i++) {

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

    private static String createJsonResponse(AnalysisResult result) {

        StringBuilder json = new StringBuilder();

        json.append("{");
        json.append("\"riskScore\":").append(result.getRiskScore()).append(",");
        json.append("\"classification\":\"")
                .append(escapeJson(result.getClassification())).append("\",");
        json.append("\"indicators\":[");

        List<String> indicators = result.getIndicators();

        for (int i = 0; i < indicators.size(); i++) {
            if (i > 0) {
                json.append(",");
            }

            json.append("\"")
                    .append(escapeJson(indicators.get(i)))
                    .append("\"");
        }

        json.append("],");

        json.append("\"recommendation\":\"")
                .append(escapeJson(result.getRecommendation())).append("\",");

        json.append("\"mlPrediction\":\"")
                .append(escapeJson(result.getMlPrediction())).append("\",");

        json.append("\"mlProbability\":")
                .append(result.getMlProbability());

        json.append("}");

        return json.toString();
    }

    private static String escapeJson(String value) {

        if (value == null) {
            return "";
        }

        return value
                .replace("\\", "\\\\")
                .replace("\"", "\\\"")
                .replace("\n", "\\n")
                .replace("\r", "\\r")
                .replace("\t", "\\t");
    }
}
