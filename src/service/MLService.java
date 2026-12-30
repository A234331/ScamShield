
package service;

import model.AnalysisResult;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class MLService {

    private static final String API_URL =
            "http://127.0.0.1:5001/predict-url";

    public static void analyzeURL(
            String url, AnalysisResult result) {

        try {
            String safeUrl = url
                    .replace("\\", "\\\\")
                    .replace("\"", "\\\"");

            String json = "{\"url\":\"" + safeUrl + "\"}";

            HttpClient client = HttpClient.newBuilder()
                    .connectTimeout(Duration.ofSeconds(5))
                    .build();

            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(API_URL))
                    .timeout(Duration.ofSeconds(15))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(json))
                    .build();

            HttpResponse<String> response = client.send(
                    request,
                    HttpResponse.BodyHandlers.ofString()
            );

            if (response.statusCode() != 200) {
                System.out.println(
                        "ML API Error: " + response.body()
                );
                return;
            }

            String body = response.body();

            Matcher predictionMatcher = Pattern.compile(
                    "\"classification\"\\s*:\\s*\"([^\"]+)\""
            ).matcher(body);

            Matcher scoreMatcher = Pattern.compile(
                    "\"risk_score\"\\s*:\\s*([0-9.]+)"
            ).matcher(body);

           if (predictionMatcher.find() && scoreMatcher.find()) {

    String prediction = predictionMatcher.group(1);
    double probability = Double.parseDouble(
            scoreMatcher.group(1)
    );

    System.out.println("ML API Response: " + body);

    result.setMlResult(prediction, probability);

} else {
    System.out.println("ML API response format is unexpected: " + body);
}

        } catch (Exception e) {
            System.out.println(
                    "ML analysis unavailable: " + e.getMessage()
            );
        }
    }
}
