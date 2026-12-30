
package service;

public class RiskCalculator {

    // =================================
    // RISK CLASSIFICATION
    // =================================

    public static String getClassification(int riskScore) {

        riskScore = normalizeScore(riskScore);

        if (riskScore >= 60) {
            return "HIGH RISK";
        }
        else if (riskScore >= 30) {
            return "SUSPICIOUS";
        }
        else {
            return "LOW RISK";
        }
    }

    // =================================
    // URL RECOMMENDATION
    // =================================

    public static String getRecommendation(int riskScore) {

        riskScore = normalizeScore(riskScore);

        if (riskScore >= 60) {
            return "Do not open this URL or provide sensitive information.";
        }
        else if (riskScore >= 30) {
            return "Be cautious. Verify this URL before opening it.";
        }
        else {
            return "No major threats detected. Always verify unfamiliar URLs.";
        }
    }

    // =================================
    // MESSAGE RECOMMENDATION
    // =================================

    public static String getMessageRecommendation(int riskScore) {

        riskScore = normalizeScore(riskScore);

        if (riskScore >= 60) {
            return "Do not respond or share sensitive information. Verify the message through official channels.";
        }
        else if (riskScore >= 30) {
            return "Be cautious. Verify the sender and message before taking action.";
        }
        else {
            return "No major threats detected. Remain alert to suspicious requests.";
        }
    }

    // =================================
    // EMAIL RECOMMENDATION
    // =================================

    public static String getEmailRecommendation(int riskScore) {

        riskScore = normalizeScore(riskScore);

        if (riskScore >= 60) {
            return "Do not respond or provide sensitive information to this email. Verify the sender through official channels.";
        }
        else if (riskScore >= 30) {
            return "Be cautious. Verify the sender and email content before responding.";
        }
        else {
            return "No major threats detected. Check the sender before responding to unfamiliar emails.";
        }
    }

    // =================================
    // SCORE NORMALIZATION
    // =================================

    public static int normalizeScore(int riskScore) {

        if (riskScore > 100) {
            return 100;
        }

        if (riskScore < 0) {
            return 0;
        }

        return riskScore;
    }
}
