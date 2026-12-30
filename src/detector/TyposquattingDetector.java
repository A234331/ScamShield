package detector;

public class TyposquattingDetector {

    private static final String[] LEGITIMATE_DOMAINS = {
            "google.com",
            "paypal.com",
            "amazon.com",
            "microsoft.com",
            "facebook.com",
            "instagram.com",
            "apple.com",
            "github.com"
    };

    public static String checkDomain(String domain) {

        domain = domain.toLowerCase();

        for (String legitimateDomain : LEGITIMATE_DOMAINS) {

            int distance = levenshteinDistance(
                    domain,
                    legitimateDomain
            );

            if (distance > 0 && distance <= 2) {

                return "Possible typosquatting detected: "
                        + domain
                        + " may imitate "
                        + legitimateDomain;
            }
        }

        return null;
    }

    private static int levenshteinDistance(
            String first,
            String second) {

        int[][] dp = new int[
                first.length() + 1
        ][
                second.length() + 1
        ];

        for (int i = 0; i <= first.length(); i++) {
            dp[i][0] = i;
        }

        for (int j = 0; j <= second.length(); j++) {
            dp[0][j] = j;
        }

        for (int i = 1; i <= first.length(); i++) {

            for (int j = 1; j <= second.length(); j++) {

                int cost;

                if (first.charAt(i - 1)
                        == second.charAt(j - 1)) {

                    cost = 0;

                } else {

                    cost = 1;
                }

                int insertion =
                        dp[i][j - 1] + 1;

                int deletion =
                        dp[i - 1][j] + 1;

                int replacement =
                        dp[i - 1][j - 1] + cost;

                dp[i][j] = Math.min(
                        Math.min(insertion, deletion),
                        replacement
                );
            }
        }

        return dp[first.length()][second.length()];
    }
}