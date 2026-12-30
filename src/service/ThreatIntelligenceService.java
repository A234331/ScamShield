package service;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class ThreatIntelligenceService {

    private static final String API_URL =
            "https://www.virustotal.com/api/v3";


    // =========================================
    // TEST API KEY
    // =========================================

    public static void testAPIKey() {

        String apiKey =
                System.getenv("VIRUSTOTAL_API_KEY");

        if (apiKey == null || apiKey.isEmpty()) {

            System.out.println(
                    "VirusTotal API key NOT found."
            );

        } else {

            System.out.println(
                    "VirusTotal API key found successfully."
            );
        }
    }


    // =========================================
    // SUBMIT URL TO VIRUSTOTAL
    // =========================================

    public static String checkURL(String url) {

        try {

            String apiKey =
                    System.getenv("VIRUSTOTAL_API_KEY");

            if (apiKey == null || apiKey.isEmpty()) {

                return "API key not found.";
            }


            String formData =
                    "url=" + URLEncoder.encode(
                            url,
                            StandardCharsets.UTF_8
                    );


            HttpRequest request =
                    HttpRequest.newBuilder()
                            .uri(URI.create(
                                    API_URL + "/urls"
                            ))
                            .header(
                                    "x-apikey",
                                    apiKey
                            )
                            .header(
                                    "Content-Type",
                                    "application/x-www-form-urlencoded"
                            )
                            .POST(
                                    HttpRequest.BodyPublishers.ofString(
                                            formData
                                    )
                            )
                            .build();


            HttpClient client =
                    HttpClient.newHttpClient();


            HttpResponse<String> response =
                    client.send(
                            request,
                            HttpResponse.BodyHandlers.ofString()
                    );


            if (response.statusCode() != 200) {

                return "VirusTotal error. HTTP status: "
                        + response.statusCode();
            }


            return response.body();


        } catch (Exception e) {

            return "Error connecting to VirusTotal: "
                    + e.getMessage();
        }
    }


    // =========================================
    // EXTRACT ANALYSIS ID
    // =========================================

    public static String extractAnalysisId(
            String response) {

        Pattern pattern =
                Pattern.compile(
                        "\"id\"\\s*:\\s*\"([^\"]+)\""
                );


        Matcher matcher =
                pattern.matcher(response);


        if (matcher.find()) {

            return matcher.group(1);
        }


        return null;
    }


    // =========================================
    // GET ANALYSIS RESULT
    // =========================================

    public static String getAnalysis(
            String analysisId) {

        try {

            String apiKey =
                    System.getenv("VIRUSTOTAL_API_KEY");


            if (apiKey == null || apiKey.isEmpty()) {

                return "API key not found.";
            }


            HttpRequest request =
                    HttpRequest.newBuilder()
                            .uri(URI.create(
                                    API_URL
                                            + "/analyses/"
                                            + analysisId
                            ))
                            .header(
                                    "x-apikey",
                                    apiKey
                            )
                            .GET()
                            .build();


            HttpClient client =
                    HttpClient.newHttpClient();


            HttpResponse<String> response =
                    client.send(
                            request,
                            HttpResponse.BodyHandlers.ofString()
                    );


            if (response.statusCode() != 200) {

                return "VirusTotal error. HTTP status: "
                        + response.statusCode();
            }


            return response.body();


        } catch (Exception e) {

            return "Error getting analysis: "
                    + e.getMessage();
        }
    }


    // =========================================
    // WAIT AND GET FINAL ANALYSIS
    // =========================================

    

public static String getFinalAnalysis(String analysisId) {

    Pattern statusPattern = Pattern.compile(
            "\"status\"\\s*:\\s*\"([^\"]+)\""
    );

    String result = "";

    // Check for up to 30 seconds
    for (int i = 1; i <= 10; i++) {

        result = getAnalysis(analysisId);

        if (result.startsWith("VirusTotal error")
                || result.startsWith("Error getting analysis")
                || result.startsWith("API key not found")) {

            System.out.println("VirusTotal error: " + result);
            return result;
        }

        Matcher matcher = statusPattern.matcher(result);

        if (matcher.find()) {

            String status = matcher.group(1);

            System.out.println(
                    "VirusTotal scan status: " + status
            );

            if (status.equals("completed")
                    || status.equals("failed")) {

                return result;
            }

        } else {

            System.out.println(
                    "Could not find analysis status in response."
            );

            System.out.println("Response: " + result);
            return result;
        }

        try {
            Thread.sleep(3000);

        } catch (InterruptedException e) {

            Thread.currentThread().interrupt();
            return "Analysis interrupted.";
        }
    }

    System.out.println(
            "VirusTotal scan did not complete within 30 seconds."
    );

    return result;
}


     
}