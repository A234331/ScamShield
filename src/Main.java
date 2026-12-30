
import service.ThreatIntelligenceService;
import java.util.Scanner;

import analyzer.URLAnalyzer;
import analyzer.MessageAnalyzer;
import analyzer.EmailAnalyzer;
import model.AnalysisResult;

public class Main {

    public static void main(String[] args) {

        // =================================
        // VIRUSTOTAL API TEST
        // =================================

        ThreatIntelligenceService.testAPIKey();

        // =================================
        // SCAMSHIELD MENU
        // =================================

        Scanner scanner = new Scanner(System.in);
        int choice = 0;

        do {

            System.out.println("\n=================================");
            System.out.println("       SCAMSHIELD - PHASE 2");
            System.out.println("=================================");
            System.out.println("1. Analyze URL");
            System.out.println("2. Analyze Message");
            System.out.println("3. Analyze Email");
            System.out.println("4. Exit");

            System.out.print("\nEnter your choice: ");

            // Read menu input safely
            String input = scanner.nextLine();

            try {

                choice = Integer.parseInt(input.trim());

            } catch (NumberFormatException e) {

                System.out.println(
                        "\nInvalid input! Please enter a number from 1 to 4."
                );

                choice = 0;
                continue;
            }

            switch (choice) {

                // =================================
                // URL ANALYSIS
                // =================================

                case 1:

                    System.out.print("\nEnter URL: ");
                    String url = scanner.nextLine();

                    AnalysisResult urlResult =
                            URLAnalyzer.analyze(url);

                    displayResult(urlResult, true);

                    break;

                // =================================
                // MESSAGE ANALYSIS
                // =================================

                case 2:

                    System.out.print("\nEnter Message: ");
                    String message = scanner.nextLine();

                    AnalysisResult messageResult =
                            MessageAnalyzer.analyze(message);

                    displayResult(messageResult, false);

                    break;

                // =================================
                // EMAIL ANALYSIS
                // =================================

                case 3:

                    System.out.print("\nEnter Sender Email: ");
                    String sender = scanner.nextLine();

                    System.out.print("Enter Email Subject: ");
                    String subject = scanner.nextLine();

                    // Read complete multiline email body
                    System.out.println(
                            "Enter Email Body (type END on a new line to finish):"
                    );

                    StringBuilder emailBody = new StringBuilder();

                    while (true) {

                        String line = scanner.nextLine();

                        // Stop reading when user types END
                        if (line.equalsIgnoreCase("END")) {
                            break;
                        }

                        emailBody.append(line).append("\n");
                    }

                    String body = emailBody.toString();

                    // Analyze complete email
                    AnalysisResult emailResult =
                            EmailAnalyzer.analyze(
                                    sender,
                                    subject,
                                    body
                            );

                    displayResult(emailResult, false);

                    break;

                // =================================
                // EXIT
                // =================================

                case 4:

                    System.out.println(
                            "\nThank you for using ScamShield!"
                    );

                    break;

                // =================================
                // INVALID CHOICE
                // =================================

                default:

                    System.out.println(
                            "\nInvalid choice! Please select 1, 2, 3, or 4."
                    );
            }

        } while (choice != 4);

        scanner.close();
    }

    // =================================
    // DISPLAY RESULT
    // =================================

    public static void displayResult(
            AnalysisResult result,
            boolean isUrlAnalysis
    ) {

        System.out.println("\n----- SCAMSHIELD RESULT -----");

        // =================================
        // RISK SCORE
        // =================================

        System.out.println(
                "\nRisk Score: "
                        + result.getRiskScore()
                        + "/100"
        );

        // =================================
        // CLASSIFICATION
        // =================================

        System.out.println(
                "Classification: "
                        + result.getClassification()
        );

        // =================================
        // URL-ONLY ANALYSIS SECTIONS
        // =================================

        if (isUrlAnalysis) {

            // =================================
            // THREAT INTELLIGENCE
            // =================================

            boolean threatFound = false;
            boolean vtCompleted = false;
            boolean vtUnavailable = false;

            for (String indicator : result.getIndicators()) {

                String lower = indicator.toLowerCase();

                if (lower.contains("virustotal detected")) {
                    threatFound = true;
                }

                if (lower.contains("virustotal analysis completed")) {
                    vtCompleted = true;
                }

                if (lower.contains("virustotal analysis unavailable")
                        || lower.contains("virustotal analysis could not be started")) {

                    vtUnavailable = true;
                }
            }

            System.out.println("\nThreat Intelligence:");

            if (threatFound) {

                System.out.println(
                        "VirusTotal reported malicious or suspicious activity"
                );

            } else if (vtCompleted) {

                System.out.println(
                        "No malicious or suspicious engines reported"
                );

            } else if (vtUnavailable) {

                System.out.println(
                        "VirusTotal analysis unavailable"
                );

            } else {

                System.out.println(
                        "VirusTotal result not available"
                );
            }

            // =================================
            // MACHINE LEARNING ANALYSIS
            // =================================

            System.out.println("\n--- Machine Learning Analysis ---");

            if (!result.getMlPrediction().equals("Not Available")) {

                System.out.println(
                        "ML Prediction: "
                                + result.getMlPrediction()
                );

                System.out.println(
                        "ML Probability: "
                                + result.getMlProbability()
                                + "%"
                );

            } else {

                System.out.println(
                        "ML Analysis: Not Available"
                );
            }
        }

        // =================================
        // DETECTED INDICATORS
        // =================================

        System.out.println("\nDetected Indicators:");

        boolean indicatorFound = false;

        for (String indicator : result.getIndicators()) {

            // Hide VirusTotal technical details
            if (indicator.toLowerCase().contains("virustotal")) {
                continue;
            }

            indicatorFound = true;

            System.out.println("- " + indicator);
        }

        if (!indicatorFound) {

            System.out.println(
                    "No suspicious indicators detected."
            );
        }

        // =================================
        // RECOMMENDATION
        // =================================

        System.out.println("\nRecommendation:");

        System.out.println(
                result.getRecommendation()
        );
    }
}
