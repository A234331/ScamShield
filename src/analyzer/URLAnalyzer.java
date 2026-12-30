
package analyzer;

import model.AnalysisResult;
import service.RiskCalculator;
import service.ThreatIntelligenceService;
import service.MLService;
import detector.TyposquattingDetector;
import detector.URLPatternDetector;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.HashSet;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class URLAnalyzer {

    public static AnalysisResult analyze(String url) {

        int riskScore = 0;

        List<String> indicators = new ArrayList<>();

        if (url == null || url.trim().isEmpty()) {

            indicators.add("Empty URL received");

            return new AnalysisResult(
                    0,
                    "LOW RISK",
                    indicators,
                    "No URL provided for analysis."
            );
        }

        url = url.trim();

        // =================================
        // 1. LOCAL URL ANALYSIS
        // =================================

        try {

            URI uri = new URI(url);

            String scheme = uri.getScheme();
            String host = uri.getHost();

            // =================================
            // HTTP CHECK
            // =================================

            if ("http".equalsIgnoreCase(scheme)) {

                riskScore += 15;

                indicators.add("Uses HTTP instead of HTTPS");
            }

            // =================================
            // DOMAIN CHECK
            // =================================

            if (host == null) {

                riskScore += 20;

                indicators.add("Invalid or missing domain");

            } else {

                // =================================
                // URL PATTERN ANALYSIS
                // =================================

                int patternRisk =
                        URLPatternDetector.calculateRisk(url);

                riskScore += patternRisk;

                // =================================
                // URL LENGTH
                // =================================

                if (url.length() > 75) {

                    indicators.add("URL is unusually long");
                }

                // =================================
                // IP ADDRESS CHECK
                // =================================

                if (host.matches(
                        "\\d+\\.\\d+\\.\\d+\\.\\d+")) {

                    riskScore += 20;

                    indicators.add(
                            "IP address used instead of domain name"
                    );
                }

                // =================================
                // SUBDOMAIN CHECK
                // =================================

                int dotCount = 0;

                for (int i = 0; i < host.length(); i++) {

                    if (host.charAt(i) == '.') {
                        dotCount++;
                    }
                }

                if (dotCount > 3) {

                    riskScore += 10;

                    indicators.add(
                            "Multiple subdomains detected"
                    );
                }

                // =================================
                // HYPHEN CHECK
                // =================================

                int hyphenCount = 0;

                for (int i = 0; i < host.length(); i++) {

                    if (host.charAt(i) == '-') {
                        hyphenCount++;
                    }
                }

                if (hyphenCount >= 3) {

                    riskScore += 10;

                    indicators.add(
                            "Excessive hyphens in domain"
                    );
                }

                // =================================
                // UNUSUAL PORT
                // =================================

                int port = uri.getPort();

                if (port != -1 &&
                        port != 80 &&
                        port != 443) {

                    indicators.add("Unusual port detected");
                }

                // =================================
                // ENCODED CHARACTERS
                // =================================

                if (url.contains("%")) {

                    indicators.add(
                            "Encoded characters detected in URL"
                    );
                }

                // =================================
                // SUSPICIOUS KEYWORDS
                // =================================

                String[] suspiciousWords = {
                        "login",
                        "verify",
                        "secure",
                        "account",
                        "update",
                        "password",
                        "bank",
                        "payment"
                };

                String lowerUrl = url.toLowerCase();

                Set<String> detectedWords = new HashSet<>();

                for (String word : suspiciousWords) {

                    if (lowerUrl.contains(word)
                            && detectedWords.add(word)) {

                        riskScore += 5;

                        indicators.add(
                                "Suspicious keyword detected: " + word
                        );
                    }
                }

                // =================================
                // TYPOSQUATTING DETECTION
                // =================================

                String domain = host;

                if (domain.startsWith("www.")) {

                    domain = domain.substring(4);
                }

                String typosquattingResult =
                        TyposquattingDetector.checkDomain(domain);

                if (typosquattingResult != null) {

                    riskScore += 25;

                    indicators.add(typosquattingResult);
                }
            }

        } catch (Exception e) {

            riskScore += 30;

            indicators.add("Invalid URL format");
        }

        // =================================
        // 2. VIRUSTOTAL ANALYSIS
        // =================================

        System.out.println(
                "\nChecking URL with VirusTotal..."
        );

        String vtSubmission =
                ThreatIntelligenceService.checkURL(url);

        String analysisId =
                ThreatIntelligenceService.extractAnalysisId(
                        vtSubmission
                );

        if (analysisId != null) {

            String vtResult =
                    ThreatIntelligenceService.getFinalAnalysis(
                            analysisId
                    );

            // =================================
            // CHECK VIRUSTOTAL RESPONSE
            // =================================

            if (vtResult == null
                    || vtResult.startsWith("VirusTotal error")
                    || vtResult.startsWith("Error getting analysis")
                    || vtResult.startsWith("API key not found")
                    || vtResult.startsWith("Analysis interrupted.")) {

                indicators.add(
                        "VirusTotal analysis unavailable"
                );

            } else {

                // =================================
                // CHECK ANALYSIS STATUS
                // =================================

                Pattern statusPattern = Pattern.compile(
                        "\"status\"\\s*:\\s*\"([^\"]+)\""
                );

                Matcher statusMatcher =
                        statusPattern.matcher(vtResult);

                if (statusMatcher.find()
                        && statusMatcher.group(1).equals("completed")) {

                    // =================================
                    // EXTRACT STATISTICS
                    // =================================

                    Pattern statsPattern = Pattern.compile(
                            "\"stats\"\\s*:\\s*\\{([^}]*)\\}"
                    );

                    Matcher statsMatcher =
                            statsPattern.matcher(vtResult);

                    if (statsMatcher.find()) {

                        String statsJson =
                                statsMatcher.group(1);

                        Integer malicious =
                                extractNumber(statsJson, "malicious");

                        Integer suspicious =
                                extractNumber(statsJson, "suspicious");

                        if (malicious != null
                                && suspicious != null) {

                            if (malicious > 0) {

                                riskScore += 40;

                                indicators.add(
                                        "VirusTotal detected "
                                                + malicious
                                                + " malicious security engine result(s)"
                                );
                            }

                            if (suspicious > 0) {

                                riskScore += 20;

                                indicators.add(
                                        "VirusTotal detected "
                                                + suspicious
                                                + " suspicious security engine result(s)"
                                );
                            }

                            indicators.add(
                                    "VirusTotal analysis completed"
                            );

                        } else {

                            indicators.add(
                                    "VirusTotal analysis unavailable: invalid statistics"
                            );
                        }

                    } else {

                        indicators.add(
                                "VirusTotal analysis unavailable: statistics missing"
                        );
                    }

                } else {

                    indicators.add(
                            "VirusTotal analysis unavailable: scan incomplete or failed"
                    );
                }
            }

        } else {

            indicators.add(
                    "VirusTotal analysis could not be started"
            );
        }

        // =================================
        // 3. NORMALIZE SCORE
        // =================================

        riskScore =
                RiskCalculator.normalizeScore(riskScore);

        // =================================
        // 4. CLASSIFICATION
        // =================================

        String classification =
                RiskCalculator.getClassification(riskScore);

        // =================================
        // 5. RECOMMENDATION
        // =================================

        String recommendation =
                RiskCalculator.getRecommendation(riskScore);

        // =================================
        // 6. CREATE RESULT
        // =================================

        AnalysisResult result = new AnalysisResult(
                riskScore,
                classification,
                indicators,
                recommendation
        );

        // =================================
        // 7. MACHINE LEARNING ANALYSIS
        // =================================

        MLService.analyzeURL(url, result);

        return result;
    }

    // =================================
    // EXTRACT NUMBER FROM JSON
    // =================================

    private static Integer extractNumber(
            String json,
            String field) {

        try {

            String searchText =
                    "\"" + field + "\"\\s*:\\s*(\\d+)";

            Pattern pattern =
                    Pattern.compile(searchText);

            Matcher matcher =
                    pattern.matcher(json);

            if (matcher.find()) {

                return Integer.parseInt(
                        matcher.group(1)
                );
            }

            return null;

        } catch (Exception e) {

            return null;
        }
    }
}
