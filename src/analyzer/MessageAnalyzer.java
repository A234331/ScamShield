
package analyzer;

import model.AnalysisResult;
import service.RiskCalculator;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class MessageAnalyzer {

    public static AnalysisResult analyze(String message) {

        int riskScore = 0;

        List<String> indicators = new ArrayList<>();

        if (message == null || message.trim().isEmpty()) {

            indicators.add("Empty message received");

            return new AnalysisResult(
                    0,
                    "LOW RISK",
                    indicators,
                    "No message content available for analysis."
            );
        }

        String lowerMessage = message.toLowerCase();

        // =================================
        // URGENCY DETECTION
        // =================================

        String[] urgencyWords = {
                "urgent", "immediately", "act now",
                "limited time", "last chance",
                "within 24 hours", "right away",
                "final warning", "respond now", "hurry"
        };

        for (String word : urgencyWords) {

            if (lowerMessage.contains(word)) {

                riskScore += 10;

                indicators.add("Urgency detected: " + word);
            }
        }

        // =================================
        // FEAR DETECTION
        // =================================

        String[] fearWords = {
                "account blocked",
                "account suspended",
                "account is suspended",
                "account has been suspended",
                "account has been blocked",
                "account is blocked",
                "legal action",
                "penalty",
                "security alert",
                "permanently blocked",
                "permanent blocking",
                "unauthorized activity",
                "account will be closed",
                "account will be terminated"
        };

        for (String word : fearWords) {

            if (lowerMessage.contains(word)) {

                // Avoid counting overlapping fear phrases
                if (word.equals("account suspended")
                        && lowerMessage.contains("account is suspended")) {
                    continue;
                }

                riskScore += 15;

                indicators.add(
                        "Fear-based message detected: " + word
                );
            }
        }

        // =================================
        // REWARD DETECTION
        // =================================

        String[] rewardWords = {
                "congratulations", "you won", "winner",
                "free prize", "lottery", "claim your prize",
                "cash reward", "lucky winner",
                "won a prize", "free gift"
        };

        for (String word : rewardWords) {

            if (lowerMessage.contains(word)) {

                riskScore += 15;

                indicators.add(
                        "Reward-based scam pattern: " + word
                );
            }
        }

        // =================================
        // CREDENTIAL THEFT DETECTION
        // =================================

        String[] credentialWords = {
                "password", "otp", "one time password",
                "verify your account", "verify account",
                "confirm your account", "bank details",
                "credit card details", "login credentials",
                "account information", "personal information",
                "share your details", "enter your pin",
                "enter your password", "share otp",
                "provide otp", "update your kyc"
        };

        for (String word : credentialWords) {

            if (lowerMessage.contains(word)) {

                riskScore += 20;

                indicators.add(
                        "Sensitive information request: " + word
                );
            }
        }

        // =================================
        // FINANCIAL FRAUD DETECTION
        // =================================

        String[] financialWords = {
                "bank account", "credit card", "debit card",
                "upi", "bank transfer", "online banking",
                "payment failed", "refund pending",
                "transaction blocked", "account balance",
                "net banking", "wallet"
        };

        for (String word : financialWords) {

            if (lowerMessage.contains(word)) {

                riskScore += 15;

                indicators.add(
                        "Financial-related content detected: " + word
                );
            }
        }

        // =================================
        // THREAT DETECTION
        // =================================

        String[] threatWords = {
                "permanent blocking",
                "permanently blocked",
                "account will be deleted",
                "service will be terminated",
                "legal consequences",
                "immediate suspension",
                "access will be denied"
        };

        for (String word : threatWords) {

            if (lowerMessage.contains(word)) {

                // Avoid duplicate scoring for overlapping fear phrases
                if (word.equals("permanent blocking")
                        && lowerMessage.contains("permanently blocked")) {
                    continue;
                }

                if (word.equals("permanent blocking")
                        && lowerMessage.contains("permanent blocking")) {
                    continue;
                }

                riskScore += 10;

                indicators.add(
                        "Threatening language detected: " + word
                );
            }
        }

        // =================================
        // URL EXTRACTION AND ANALYSIS
        // =================================

        String urlRegex = "(https?://[^\\s]+)";

        Pattern pattern = Pattern.compile(urlRegex);

        Matcher matcher = pattern.matcher(message);

        while (matcher.find()) {

            String url = matcher.group();

            indicators.add("URL found in message: " + url);

            AnalysisResult urlResult = URLAnalyzer.analyze(url);

            riskScore += urlResult.getRiskScore();

            indicators.addAll(urlResult.getIndicators());
        }

        // =================================
        // NORMALIZE SCORE
        // =================================

        riskScore = RiskCalculator.normalizeScore(riskScore);

        // =================================
        // CLASSIFICATION
        // =================================

        String classification =
                RiskCalculator.getClassification(riskScore);

        // =================================
        // RECOMMENDATION
        // =================================

        String recommendation =
                RiskCalculator.getMessageRecommendation(riskScore);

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
