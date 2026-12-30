
package model;

import java.util.List;

public class AnalysisResult {

    private int riskScore;
    private String classification;
    private List<String> indicators;
    private String recommendation;

    // Machine Learning fields
    private String mlPrediction;
    private double mlProbability;

    public AnalysisResult(
            int riskScore,
            String classification,
            List<String> indicators,
            String recommendation) {

        this.riskScore = riskScore;
        this.classification = classification;
        this.indicators = indicators;
        this.recommendation = recommendation;

        // Default values when ML is not used
        this.mlPrediction = "Not Available";
        this.mlProbability = -1;
    }

    public int getRiskScore() {
        return riskScore;
    }

    public String getClassification() {
        return classification;
    }

    public List<String> getIndicators() {
        return indicators;
    }

    public String getRecommendation() {
        return recommendation;
    }

    public String getMlPrediction() {
        return mlPrediction;
    }

    public double getMlProbability() {
        return mlProbability;
    }

    public void setMlResult(
            String mlPrediction,
            double mlProbability) {

        this.mlPrediction = mlPrediction;
        this.mlProbability = mlProbability;
    }
}
