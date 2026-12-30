package detector;

import java.net.URI;

public class URLPatternDetector {

    public static int calculateRisk(String url) {

        int riskScore = 0;

        try {

            URI uri = new URI(url);

            String host = uri.getHost();

            // Check for missing domain
            if (host == null) {
                return 20;
            }

            // 1. Check URL length
            if (url.length() > 75) {
                riskScore += 10;
            }

            // 2. Check IP address
            if (host.matches("\\d+\\.\\d+\\.\\d+\\.\\d+")) {
                riskScore += 20;
            }

            // 3. Check number of subdomains
            int dotCount = 0;

            for (int i = 0; i < host.length(); i++) {

                if (host.charAt(i) == '.') {
                    dotCount++;
                }
            }

            if (dotCount > 3) {
                riskScore += 10;
            }

            // 4. Check excessive hyphens
            int hyphenCount = 0;

            for (int i = 0; i < host.length(); i++) {

                if (host.charAt(i) == '-') {
                    hyphenCount++;
                }
            }

            if (hyphenCount >= 3) {
                riskScore += 10;
            }

            // 5. Check unusual port
            int port = uri.getPort();

            if (port != -1 &&
                port != 80 &&
                port != 443) {

                riskScore += 10;
            }

            // 6. Check encoded characters
            if (url.contains("%")) {
                riskScore += 5;
            }

        } catch (Exception e) {

            riskScore += 20;
        }

        return riskScore;
    }
}