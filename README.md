# SOC Lens

Browser-based security log analysis. Load an Excel or CSV export from your SIEM, detect attack patterns, group findings into incidents, and generate reports.

Interface language: Spanish by default, English available with the **EN / ES** button at the top of the page.

## Privacy

Data is processed inside the browser of the person using the tool. Nothing is sent to a server, except when you enable the AI assistant (it sends fragments of the analysis to the API you choose) or the IOC lookup links (VirusTotal, AbuseIPDB, Shodan).

**Never commit log files, exported cases, reports or API keys to the repository.** The `.gitignore` helps, but reviewing what you commit is your responsibility.

## Usage

1. Download the `.zip` of the latest version from *Releases* and unzip it. It must contain `index.html`, the `js/` folder and the `vendor/` folder: the app needs all three.
2. Open it in Edge or Chrome. Click **✨ Demo** to try it with synthetic data.

## Development

    npm install
    npm run vendor      # downloads the libraries into vendor/ (once)
    npm test            # runs the tests

Before publishing, `vendor/` must be committed to the repository: the Release workflow checks for it. The test workflow packages `index.html` with its scripts inline before running the tests; the repository copy is not modified.

## Publishing a version

Create a tag in the format `v1.0.0`. The GitHub Actions workflow runs the tests and, if they pass, publishes a `.zip` with `index.html`, `js/` and `vendor/`, together with SHA-256 hashes. To verify a download, compare the hash of the `.zip` with `SHA256SUMS.txt`.

    git tag v1.0.0
    git push origin v1.0.0

## Limitations

- Findings are indicators that must be validated against the original logs.
- Detection thresholds and triage deadlines are starting values, adjustable in Settings. You can export that configuration and your rules to a JSON file to share with your team; the file does not include cases, account lists or the report template.
- Some individual finding texts are generated in Spanish even when the report is in English.

## License

To be determined.
