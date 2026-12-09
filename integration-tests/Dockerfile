# Test runner image (T022). Playwright tag must match playwright.version in the parent POM.
# Ships JDK 25 and Maven 3.9.12; modules compile with --release 21.
FROM mcr.microsoft.com/playwright/java:v1.65.0-noble
WORKDIR /workspace
ENTRYPOINT ["/workspace/scripts/run-in-runner.sh"]
