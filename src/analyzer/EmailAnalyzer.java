
package analyzer;

import model.AnalysisResult;
import service.RiskCalculator;

import java.util.ArrayList;
import java.util.List;

public class EmailAnalyzer {

    public static AnalysisResult analyze(
            String sender,
            String subject,
            String body) {

        int riskScore = 0;

        List<String> indicators = new ArrayList<>();

        // =================================
        // HANDLE EMPTY INPUTS
        // =================================

        if (sender == null) sender = "";
        if (subject == null) subject = "";
        if (body == null) body = "";

        String lowerSender = sender.toLowerCase().trim();
        String lowerSubject = subject.toLowerCase().trim();

        // =================================
        // SENDER VALIDATION
        // =================================

        if (lowerSender.isEmpty()) {

            riskScore += 15;

            indicators.add("Sender email address is missing");

        } else if (!lowerSender.matches(
                "^[a-z0-9._%+\\-]+@[a-z0-9.\\-]+\\.[a-z]{2,}$")) {

            riskScore += 15;

            indicators.add("Invalid or unusual sender email format");
        }

        // =================================
        // EXTRACT SENDER DOMAIN
        // =================================

        String senderDomain = "";

        int atIndex = lowerSender.lastIndexOf("@");

        if (atIndex != -1 && atIndex < lowerSender.length() - 1) {

            senderDomain = lowerSender.substring(atIndex + 1);
        }

        // =================================
        // BRAND IMPERSONATION DETECTION
        // =================================

        String[] suspiciousSenderPatterns = {
                "paypa1",
                "amaz0n",
                "g00gle",
                "micr0soft",
                "app1e",
                "faceb00k",
                "pay-pal",
                "amazon-security",
                "paypal-security",
                "google-support",
                "microsoft-support"
        };

        for (String pattern : suspiciousSenderPatterns) {

            if (senderDomain.contains(pattern)) {

                riskScore += 25;

                indicators.add(
                        "Possible fake sender domain detected: " + pattern
                );

                break;
            }
        }

        // =================================
        // SUSPICIOUS DOMAIN KEYWORDS
        // =================================

        String[] suspiciousDomainWords = {
                "verify",
                "secure",
                "account",
                "support",
                "login",
                "update",
                "confirm",
                "alert"
        };

        for (String word : suspiciousDomainWords) {

            if (senderDomain.contains(word)) {

                riskScore += 5;

                indicators.add(
                        "Suspicious keyword in sender domain: " + word
                );
            }
        }

        // =================================
        // SUBJECT ANALYSIS
        // =================================

        String[] suspiciousSubjects = {
                "urgent",
                "verify",
                "account suspended",
                "account blocked",
                "action required",
                "security alert",
                "final warning",
                "unusual activity",
                "password expired",
                "payment failed",
                "confirm your identity",
                "immediate action",
                "limited time",
                "account verification",
                "update your kyc",
                "claim your reward",
                "payment overdue",
                "mailbox full"
        };

        for (String word : suspiciousSubjects) {

            if (lowerSubject.contains(word)) {

                riskScore += 10;

                indicators.add(
                        "Suspicious email subject: " + word
                );
            }
        }

        // =================================
        // EMPTY SUBJECT DETECTION
        // =================================

        if (lowerSubject.isEmpty()) {

            indicators.add("Email subject is empty");
        }

        // =================================
        // BODY ANALYSIS
        // =================================

        AnalysisResult bodyResult =
                MessageAnalyzer.analyze(body);
                  System.out.println("DEBUG BODY: " + body);
System.out.println("DEBUG BODY SCORE: " + bodyResult.getRiskScore());
System.out.println("DEBUG BODY INDICATORS: "
        + bodyResult.getIndicators());

        riskScore += bodyResult.getRiskScore();

        indicators.addAll(
                bodyResult.getIndicators()
        );

        // =================================
        // NORMALIZE SCORE
        // =================================

        riskScore =
                RiskCalculator.normalizeScore(riskScore);

        // =================================
        // CLASSIFICATION
        // =================================

        String classification =
                RiskCalculator.getClassification(riskScore);

        // =================================
        // RECOMMENDATION
        // =================================

        String recommendation =
                RiskCalculator.getEmailRecommendation(riskScore);

        // =================================
        // RETURN RESULT
        // =================================

        return new AnalysisResult(
                riskScore,
                classification,
                indicators,
                recommendation
        );
    }
}
