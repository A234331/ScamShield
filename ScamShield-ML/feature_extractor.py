
from urllib.parse import urlparse, parse_qsl
import json
import requests
from bs4 import BeautifulSoup


# ---------------------------------
# 1. Normalize and validate URL
# ---------------------------------

def normalize_url(url):

    url = url.strip()

    if not url:
        raise ValueError("URL cannot be empty")

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    parsed = urlparse(url)

    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS URLs are supported")

    if not parsed.hostname:
        raise ValueError("Invalid URL")

    return url


# ---------------------------------
# 2. Extract URL-based features
# ---------------------------------

def extract_url_features(url):

    url = normalize_url(url)

    parsed = urlparse(url)

    path = parsed.path

    features = {

        "PathLevel": len([
            part for part in path.split("/") if part
        ]),

        "UrlLength": len(url),

        "NumDash": url.count("-"),

        "NumQueryComponents": len(
            parse_qsl(
                parsed.query,
                keep_blank_values=True
            )
        ),

        "NumNumericChars": sum(
            char.isdigit() for char in url
        ),

        "PathLength": len(path)
    }

    return features


# ---------------------------------
# 3. Download and inspect webpage
# ---------------------------------

def inspect_webpage(url):

    url = normalize_url(url)

    try:

        response = requests.get(
            url,
            timeout=10,
            headers={
                "User-Agent": "ScamShield/1.0"
            }
        )

        response.raise_for_status()

        soup = BeautifulSoup(
            response.text,
            "html.parser"
        )

        print("\n--- Webpage Information ---")

        if soup.title and soup.title.string:
            print(
                "Page Title:",
                soup.title.string.strip()
            )
        else:
            print("Page Title: No title")

        print("Hyperlinks:", len(soup.find_all("a")))
        print("Forms:", len(soup.find_all("form")))
        print("Scripts:", len(soup.find_all("script")))
        print("Meta Tags:", len(soup.find_all("meta")))
        print("Link Tags:", len(soup.find_all("link")))

        return soup

    except requests.RequestException as e:

        print("Unable to access webpage:", e)

        return None


# ---------------------------------
# 4. Main program
# ---------------------------------

if __name__ == "__main__":

    test_url = "https://www.wikipedia.org/"

    # Normalize URL
    normalized_url = normalize_url(test_url)

    print("Normalized URL:", normalized_url)

    # Extract six URL-based features
    result = extract_url_features(normalized_url)

    print("\n--- Extracted URL Features ---")

    print(json.dumps(result, indent=4))

    # Inspect webpage HTML
    webpage = inspect_webpage(normalized_url)

    if webpage is not None:

        print("\nWebpage HTML downloaded successfully!")

