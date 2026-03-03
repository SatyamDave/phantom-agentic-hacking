"""Intelligence API endpoints — enriched issue data with compliance, CVE, and remediation."""

from fastapi import APIRouter, HTTPException
from server.endpoints.assessments import assessment_registry

router = APIRouter()

# CWE → comprehensive security intelligence mapping
# Each entry: compliance controls, CVE references, CVSS range, remediation guidance
VULN_INTEL: dict[str, dict] = {
    "CWE-89": {
        "name": "SQL Injection",
        "cvss": {"min": 8.6, "max": 10.0, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"},
        "cves": [
            {"id": "CVE-2024-27956", "desc": "WordPress SQL injection via wp-automatic plugin, unauthenticated RCE", "cvss": 9.9},
            {"id": "CVE-2023-34362", "desc": "MOVEit Transfer SQL injection leading to mass data exfiltration", "cvss": 9.8},
            {"id": "CVE-2023-36884", "desc": "Microsoft Office SQL injection chain used in zero-day attacks", "cvss": 8.8},
            {"id": "CVE-2019-2725", "desc": "Oracle WebLogic deserialization + SQL injection RCE", "cvss": 9.8},
        ],
        "remediation": "Use parameterized queries or prepared statements for all database interactions. Never concatenate user input into SQL strings. Apply an ORM or query builder, and enforce least-privilege DB accounts.",
        "iso27001": [
            {"control": "A.14.2.5", "title": "Secure system engineering principles", "detail": "Input validation and parameterized queries not enforced"},
            {"control": "A.14.2.1", "title": "Secure development policy", "detail": "Secure coding standards not followed for database interactions"},
        ],
        "hipaa": [
            {"section": "\u00a7164.312(a)(1)", "title": "Access Control", "detail": "SQL injection enables unauthorized access to ePHI"},
            {"section": "\u00a7164.312(e)(1)", "title": "Transmission Security", "detail": "Unsanitized queries may expose data in transit"},
        ],
        "soc2": [
            {"criteria": "CC6.1", "title": "Logical and Physical Access Controls", "detail": "Injection bypasses application-level access controls"},
            {"criteria": "CC7.2", "title": "System Operations Monitoring", "detail": "Injection attacks should be detected and blocked"},
        ],
    },
    "CWE-79": {
        "name": "Cross-Site Scripting (XSS)",
        "cvss": {"min": 5.4, "max": 9.6, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N"},
        "cves": [
            {"id": "CVE-2024-21388", "desc": "Microsoft Edge browser extension XSS allowing silent install of extensions", "cvss": 6.5},
            {"id": "CVE-2023-29489", "desc": "cPanel stored XSS bypassing CSP, affecting millions of sites", "cvss": 6.1},
            {"id": "CVE-2023-46747", "desc": "F5 BIG-IP XSS to authentication bypass leading to RCE", "cvss": 9.8},
            {"id": "CVE-2020-11022", "desc": "jQuery XSS via HTML injection in jQuery.htmlPrefilter", "cvss": 6.1},
        ],
        "remediation": "Encode all user-controlled output using context-aware escaping (HTML, JS, URL, CSS). Deploy Content-Security-Policy headers. Use frameworks with auto-escaping (React JSX, Jinja2 autoescape).",
        "iso27001": [
            {"control": "A.14.2.5", "title": "Secure system engineering principles", "detail": "Output encoding and CSP not implemented"},
            {"control": "A.14.1.2", "title": "Securing application services", "detail": "Application fails to sanitize user-controlled output"},
        ],
        "hipaa": [
            {"section": "\u00a7164.312(a)(1)", "title": "Access Control", "detail": "XSS can hijack authenticated sessions accessing ePHI"},
            {"section": "\u00a7164.312(c)(1)", "title": "Integrity", "detail": "XSS can modify displayed data, compromising integrity"},
        ],
        "soc2": [
            {"criteria": "CC6.1", "title": "Logical and Physical Access Controls", "detail": "Session hijacking via XSS bypasses access controls"},
            {"criteria": "CC6.6", "title": "Restricting Access", "detail": "Reflected/stored XSS enables unauthorized actions"},
        ],
    },
    "CWE-918": {
        "name": "Server-Side Request Forgery (SSRF)",
        "cvss": {"min": 7.5, "max": 9.8, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N"},
        "cves": [
            {"id": "CVE-2024-21893", "desc": "Ivanti Connect Secure SSRF leading to authentication bypass", "cvss": 8.2},
            {"id": "CVE-2023-42793", "desc": "JetBrains TeamCity SSRF to RCE, used in SolarWinds-style attacks", "cvss": 9.8},
            {"id": "CVE-2021-26855", "desc": "Microsoft Exchange ProxyLogon SSRF enabling full server compromise", "cvss": 9.8},
            {"id": "CVE-2019-17558", "desc": "Apache Solr SSRF allowing remote code execution via Velocity templates", "cvss": 9.8},
        ],
        "remediation": "Validate and allowlist destination URLs/IPs. Block requests to internal/private IP ranges (10.x, 172.16.x, 169.254.x). Use a dedicated egress proxy. Disable HTTP redirects on server-side requests.",
        "iso27001": [
            {"control": "A.13.1.1", "title": "Network controls", "detail": "Server can be used to access internal network resources"},
            {"control": "A.14.2.5", "title": "Secure system engineering principles", "detail": "URL validation and allowlisting not implemented"},
        ],
        "hipaa": [
            {"section": "\u00a7164.312(a)(1)", "title": "Access Control", "detail": "SSRF can reach internal services hosting ePHI"},
            {"section": "\u00a7164.308(a)(4)", "title": "Information Access Management", "detail": "Internal resources accessible without authorization"},
        ],
        "soc2": [
            {"criteria": "CC6.1", "title": "Logical and Physical Access Controls", "detail": "SSRF bypasses network segmentation controls"},
            {"criteria": "CC6.6", "title": "Restricting Access", "detail": "Server-side requests not restricted to authorized destinations"},
        ],
    },
    "CWE-287": {
        "name": "Improper Authentication",
        "cvss": {"min": 7.5, "max": 9.8, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
        "cves": [
            {"id": "CVE-2024-1709", "desc": "ConnectWise ScreenConnect auth bypass enabling full admin takeover", "cvss": 10.0},
            {"id": "CVE-2023-22515", "desc": "Atlassian Confluence auth bypass allowing admin account creation", "cvss": 10.0},
            {"id": "CVE-2023-46805", "desc": "Ivanti Connect Secure auth bypass chained with command injection", "cvss": 8.2},
            {"id": "CVE-2022-22965", "desc": "Spring4Shell — Spring Framework RCE via class loader manipulation", "cvss": 9.8},
        ],
        "remediation": "Enforce strong authentication on all endpoints. Use proven auth libraries (Passport.js, Spring Security, Django Auth). Implement MFA for sensitive operations. Never rely solely on client-side auth checks.",
        "iso27001": [
            {"control": "A.9.2.1", "title": "User registration and de-registration", "detail": "Authentication mechanism can be bypassed"},
            {"control": "A.9.4.2", "title": "Secure log-on procedures", "detail": "Login procedures do not adequately verify identity"},
        ],
        "hipaa": [
            {"section": "\u00a7164.312(d)", "title": "Person or Entity Authentication", "detail": "Authentication bypass allows unauthorized access to ePHI"},
            {"section": "\u00a7164.312(a)(1)", "title": "Access Control", "detail": "Unique user identification compromised"},
        ],
        "soc2": [
            {"criteria": "CC6.1", "title": "Logical and Physical Access Controls", "detail": "Authentication controls can be circumvented"},
            {"criteria": "CC6.2", "title": "User Authentication", "detail": "Identity verification mechanisms are inadequate"},
        ],
    },
    "CWE-639": {
        "name": "Insecure Direct Object Reference (IDOR)",
        "cvss": {"min": 6.5, "max": 8.6, "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"},
        "cves": [
            {"id": "CVE-2024-23334", "desc": "aiohttp path traversal IDOR accessing arbitrary files on server", "cvss": 7.5},
            {"id": "CVE-2023-37580", "desc": "Zimbra Collaboration IDOR in email retrieval (exploited in-the-wild)", "cvss": 6.1},
            {"id": "CVE-2019-12725", "desc": "Zeroshell IDOR leading to remote code execution", "cvss": 9.8},
        ],
        "remediation": "Enforce server-side authorization checks on every object access. Use indirect references (UUIDs) instead of sequential IDs. Verify the requesting user owns or has access to the requested resource.",
        "iso27001": [
            {"control": "A.9.4.1", "title": "Information access restriction", "detail": "Authorization not enforced on object-level access"},
            {"control": "A.14.2.5", "title": "Secure system engineering principles", "detail": "Object references not validated against user permissions"},
        ],
        "hipaa": [
            {"section": "\u00a7164.312(a)(1)", "title": "Access Control", "detail": "IDOR enables access to other users' ePHI records"},
            {"section": "\u00a7164.308(a)(4)", "title": "Information Access Management", "detail": "Access not limited to authorized scope"},
        ],
        "soc2": [
            {"criteria": "CC6.1", "title": "Logical and Physical Access Controls", "detail": "Object-level authorization not enforced"},
            {"criteria": "CC6.3", "title": "Role-Based Access", "detail": "Users can access objects outside their authorized scope"},
        ],
    },
    "CWE-614": {
        "name": "Sensitive Cookie Without Secure Flag",
        "cvss": {"min": 4.3, "max": 5.3, "vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N"},
        "cves": [
            {"id": "CVE-2023-31047", "desc": "Django session cookie misconfiguration allowing session hijacking", "cvss": 5.3},
            {"id": "CVE-2021-22119", "desc": "Spring Security session fixation via insecure cookie handling", "cvss": 7.5},
        ],
        "remediation": "Set Secure, HttpOnly, and SameSite=Strict flags on all session cookies. Enforce HTTPS across the entire application. Use __Host- prefix for critical cookies.",
        "iso27001": [
            {"control": "A.14.1.2", "title": "Securing application services", "detail": "Session cookies not secured with Secure flag"},
        ],
        "hipaa": [
            {"section": "\u00a7164.312(e)(1)", "title": "Transmission Security", "detail": "Cookies may be transmitted over unencrypted connections"},
        ],
        "soc2": [
            {"criteria": "CC6.1", "title": "Logical and Physical Access Controls", "detail": "Session tokens exposed to interception"},
        ],
    },
    "CWE-693": {
        "name": "Protection Mechanism Failure",
        "cvss": {"min": 4.3, "max": 7.5, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N"},
        "cves": [
            {"id": "CVE-2024-22243", "desc": "Spring Framework URL parsing bypass of security controls", "cvss": 8.1},
            {"id": "CVE-2023-44487", "desc": "HTTP/2 Rapid Reset DDoS — missing rate limiting on protocol level", "cvss": 7.5},
            {"id": "CVE-2021-44228", "desc": "Log4Shell — JNDI injection bypassing Java security sandbox", "cvss": 10.0},
        ],
        "remediation": "Deploy all security headers: Content-Security-Policy, Strict-Transport-Security (max-age=31536000), X-Content-Type-Options: nosniff, X-Frame-Options: DENY, Permissions-Policy. Audit headers per endpoint.",
        "iso27001": [
            {"control": "A.14.2.5", "title": "Secure system engineering principles", "detail": "Security headers (CSP, HSTS, X-Frame-Options) missing"},
        ],
        "hipaa": [
            {"section": "\u00a7164.312(e)(1)", "title": "Transmission Security", "detail": "Missing HSTS allows downgrade attacks"},
        ],
        "soc2": [
            {"criteria": "CC6.1", "title": "Logical and Physical Access Controls", "detail": "Browser-level protections not configured"},
        ],
    },
    "CWE-16": {
        "name": "Configuration",
        "cvss": {"min": 5.3, "max": 7.5, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},
        "cves": [
            {"id": "CVE-2024-3400", "desc": "Palo Alto PAN-OS misconfiguration leading to unauthenticated RCE", "cvss": 10.0},
            {"id": "CVE-2023-25690", "desc": "Apache HTTP Server misconfiguration enabling HTTP request smuggling", "cvss": 9.8},
            {"id": "CVE-2022-41040", "desc": "Microsoft Exchange ProxyNotShell — misconfigured autodiscover endpoint", "cvss": 8.8},
        ],
        "remediation": "Review and harden server configuration against CIS Benchmarks. Disable directory listing, debug endpoints, and default credentials. Implement configuration-as-code with automated security baseline checks.",
        "iso27001": [
            {"control": "A.14.2.5", "title": "Secure system engineering principles", "detail": "Security misconfiguration detected"},
            {"control": "A.12.6.1", "title": "Management of technical vulnerabilities", "detail": "System not hardened against known config issues"},
        ],
        "hipaa": [
            {"section": "\u00a7164.312(a)(1)", "title": "Access Control", "detail": "Misconfiguration may expose protected data"},
        ],
        "soc2": [
            {"criteria": "CC7.1", "title": "Configuration Management", "detail": "System configuration does not meet security baseline"},
        ],
    },
    "CWE-200": {
        "name": "Information Exposure",
        "cvss": {"min": 4.3, "max": 7.5, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},
        "cves": [
            {"id": "CVE-2024-21887", "desc": "Ivanti Connect Secure information disclosure enabling attack chain", "cvss": 9.1},
            {"id": "CVE-2023-35078", "desc": "Ivanti EPMM unauthenticated API access exposing PII of all users", "cvss": 10.0},
            {"id": "CVE-2021-21985", "desc": "VMware vCenter info disclosure leading to remote code execution", "cvss": 9.8},
        ],
        "remediation": "Suppress verbose error messages and stack traces in production. Remove server version headers. Implement structured error responses that don't leak internals. Audit API responses for sensitive data leakage.",
        "iso27001": [
            {"control": "A.18.1.4", "title": "Privacy and protection of PII", "detail": "Sensitive information exposed in responses"},
            {"control": "A.14.2.5", "title": "Secure system engineering principles", "detail": "Error messages leak internal details"},
        ],
        "hipaa": [
            {"section": "\u00a7164.312(a)(1)", "title": "Access Control", "detail": "Information disclosure may include ePHI"},
            {"section": "\u00a7164.312(c)(1)", "title": "Integrity", "detail": "Data exposure undermines confidentiality controls"},
        ],
        "soc2": [
            {"criteria": "CC6.1", "title": "Logical and Physical Access Controls", "detail": "Sensitive data accessible without proper authorization"},
        ],
    },
    "CWE-1021": {
        "name": "Clickjacking",
        "cvss": {"min": 4.3, "max": 6.1, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"},
        "cves": [
            {"id": "CVE-2023-3484", "desc": "GitLab clickjacking on issue tracker enabling unauthorized actions", "cvss": 6.5},
            {"id": "CVE-2021-22912", "desc": "Rocket.Chat clickjacking allowing admin account compromise", "cvss": 6.1},
        ],
        "remediation": "Set X-Frame-Options: DENY (or SAMEORIGIN if framing needed). Add Content-Security-Policy: frame-ancestors 'none'. Both headers should be set for browser compatibility.",
        "iso27001": [
            {"control": "A.14.1.2", "title": "Securing application services", "detail": "X-Frame-Options or CSP frame-ancestors not set"},
        ],
        "hipaa": [
            {"section": "\u00a7164.312(a)(1)", "title": "Access Control", "detail": "Clickjacking can trick users into unauthorized actions"},
        ],
        "soc2": [
            {"criteria": "CC6.1", "title": "Logical and Physical Access Controls", "detail": "UI redress attacks not prevented"},
        ],
    },
    "CWE-311": {
        "name": "Missing Encryption of Sensitive Data",
        "cvss": {"min": 5.9, "max": 7.5, "vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"},
        "cves": [
            {"id": "CVE-2024-0204", "desc": "Fortra GoAnywhere auth bypass via missing TLS enforcement", "cvss": 9.8},
            {"id": "CVE-2023-0286", "desc": "OpenSSL X.509 certificate verification bypass", "cvss": 7.4},
            {"id": "CVE-2022-0778", "desc": "OpenSSL infinite loop in certificate parsing (BN_mod_sqrt)", "cvss": 7.5},
        ],
        "remediation": "Enforce HTTPS everywhere with HSTS (Strict-Transport-Security: max-age=31536000; includeSubDomains; preload). Redirect all HTTP to HTTPS. Use TLS 1.2+ only. Disable weak cipher suites.",
        "iso27001": [
            {"control": "A.10.1.1", "title": "Policy on the use of cryptographic controls", "detail": "Data transmitted without encryption"},
            {"control": "A.14.1.2", "title": "Securing application services", "detail": "HSTS not enforced"},
        ],
        "hipaa": [
            {"section": "\u00a7164.312(e)(1)", "title": "Transmission Security", "detail": "ePHI may be transmitted without encryption"},
            {"section": "\u00a7164.312(a)(2)(iv)", "title": "Encryption and Decryption", "detail": "Encryption not implemented for data at rest/in transit"},
        ],
        "soc2": [
            {"criteria": "CC6.1", "title": "Logical and Physical Access Controls", "detail": "Data not encrypted in transit"},
            {"criteria": "CC6.7", "title": "Encryption", "detail": "Cryptographic controls insufficient"},
        ],
    },
    "CWE-352": {
        "name": "Cross-Site Request Forgery (CSRF)",
        "cvss": {"min": 4.3, "max": 8.8, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"},
        "cves": [
            {"id": "CVE-2024-1071", "desc": "WordPress Ultimate Member CSRF + SQLi enabling account takeover", "cvss": 9.8},
            {"id": "CVE-2023-28432", "desc": "MinIO CSRF on admin API allowing credential theft", "cvss": 7.5},
            {"id": "CVE-2022-36804", "desc": "Atlassian Bitbucket CSRF leading to remote code execution", "cvss": 8.8},
        ],
        "remediation": "Implement anti-CSRF tokens on all state-changing endpoints. Use SameSite=Strict cookie attribute. Verify Origin/Referer headers on the server. For APIs, require non-simple Content-Type (application/json).",
        "iso27001": [
            {"control": "A.14.2.5", "title": "Secure system engineering principles", "detail": "Anti-CSRF tokens not implemented"},
        ],
        "hipaa": [
            {"section": "\u00a7164.312(a)(1)", "title": "Access Control", "detail": "CSRF enables unauthorized state-changing actions"},
        ],
        "soc2": [
            {"criteria": "CC6.1", "title": "Logical and Physical Access Controls", "detail": "Request origin not validated"},
        ],
    },
    "CWE-22": {
        "name": "Path Traversal",
        "cvss": {"min": 7.5, "max": 9.8, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
        "cves": [
            {"id": "CVE-2024-4577", "desc": "PHP-CGI argument injection via path traversal on Windows", "cvss": 9.8},
            {"id": "CVE-2024-0012", "desc": "Palo Alto PAN-OS path traversal to authentication bypass", "cvss": 9.8},
            {"id": "CVE-2023-34124", "desc": "SonicWall GMS path traversal enabling arbitrary file read", "cvss": 9.8},
        ],
        "remediation": "Canonicalize file paths and validate against a base directory. Never use user input directly in file operations. Use allowlists for permitted file names/extensions.",
        "iso27001": [
            {"control": "A.14.2.5", "title": "Secure system engineering principles", "detail": "File path input not sanitized against traversal sequences"},
        ],
        "hipaa": [
            {"section": "\u00a7164.312(a)(1)", "title": "Access Control", "detail": "Path traversal can access files containing ePHI"},
        ],
        "soc2": [
            {"criteria": "CC6.1", "title": "Logical and Physical Access Controls", "detail": "File system access controls bypassed via path manipulation"},
        ],
    },
    "CWE-502": {
        "name": "Deserialization of Untrusted Data",
        "cvss": {"min": 8.1, "max": 10.0, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"},
        "cves": [
            {"id": "CVE-2023-50164", "desc": "Apache Struts deserialization RCE via file upload path traversal", "cvss": 9.8},
            {"id": "CVE-2022-22947", "desc": "Spring Cloud Gateway SpEL injection via deserialization", "cvss": 10.0},
        ],
        "remediation": "Never deserialize untrusted data. Use safe formats (JSON) instead of native serialization. If serialization is required, use signing/HMAC validation and type allowlists.",
        "iso27001": [
            {"control": "A.14.2.5", "title": "Secure system engineering principles", "detail": "Untrusted data deserialized without validation"},
        ],
        "hipaa": [
            {"section": "\u00a7164.312(a)(1)", "title": "Access Control", "detail": "Deserialization RCE enables complete system compromise"},
        ],
        "soc2": [
            {"criteria": "CC6.1", "title": "Logical and Physical Access Controls", "detail": "Input validation bypassed via deserialization gadgets"},
        ],
    },
    "CWE-78": {
        "name": "OS Command Injection",
        "cvss": {"min": 8.8, "max": 10.0, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"},
        "cves": [
            {"id": "CVE-2024-3400", "desc": "Palo Alto PAN-OS command injection in GlobalProtect (zero-day)", "cvss": 10.0},
            {"id": "CVE-2024-21887", "desc": "Ivanti Connect Secure command injection chained with SSRF", "cvss": 9.1},
            {"id": "CVE-2023-20198", "desc": "Cisco IOS XE command injection enabling implant deployment", "cvss": 10.0},
        ],
        "remediation": "Never pass user input to shell commands. Use language-native APIs instead of shell exec. If unavoidable, use strict allowlists and parameterized command execution (e.g., subprocess with list args, not shell=True).",
        "iso27001": [
            {"control": "A.14.2.5", "title": "Secure system engineering principles", "detail": "User input passed to OS commands without sanitization"},
        ],
        "hipaa": [
            {"section": "\u00a7164.312(a)(1)", "title": "Access Control", "detail": "Command injection enables full server compromise and ePHI access"},
        ],
        "soc2": [
            {"criteria": "CC6.1", "title": "Logical and Physical Access Controls", "detail": "OS-level access gained through injection"},
        ],
    },
    "CWE-943": {
        "name": "NoSQL Injection",
        "cvss": {"min": 7.5, "max": 9.8, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
        "cves": [
            {"id": "CVE-2021-22911", "desc": "Rocket.Chat NoSQL injection enabling admin account takeover", "cvss": 9.8},
            {"id": "CVE-2023-22894", "desc": "Strapi NoSQL injection via filters parameter", "cvss": 8.8},
            {"id": "CVE-2021-20736", "desc": "Mercari API NoSQL injection exposing user data", "cvss": 7.5},
        ],
        "remediation": "Sanitize all user inputs before passing to NoSQL queries. Use parameterized queries or ODM methods (Mongoose .find() with explicit fields). Never pass raw user input to $where, $regex, or $gt operators.",
        "iso27001": [
            {"control": "A.14.2.5", "title": "Secure system engineering principles", "detail": "NoSQL query construction not parameterized"},
            {"control": "A.14.2.1", "title": "Secure development policy", "detail": "Input validation absent for NoSQL operators"},
        ],
        "hipaa": [
            {"section": "\u00a7164.312(a)(1)", "title": "Access Control", "detail": "NoSQL injection enables unauthorized database access"},
        ],
        "soc2": [
            {"criteria": "CC6.1", "title": "Logical and Physical Access Controls", "detail": "Database access controls bypassed via NoSQL injection"},
        ],
    },
    "CWE-611": {
        "name": "XML External Entity (XXE)",
        "cvss": {"min": 7.5, "max": 9.8, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:L"},
        "cves": [
            {"id": "CVE-2024-29847", "desc": "Ivanti Endpoint Manager XXE to RCE via deserialization", "cvss": 9.8},
            {"id": "CVE-2023-37979", "desc": "WordPress Ninja Forms XXE via file upload", "cvss": 8.8},
            {"id": "CVE-2021-21975", "desc": "VMware vRealize Operations Manager SSRF via XXE", "cvss": 7.5},
        ],
        "remediation": "Disable external entity processing in all XML parsers. Set XMLReader features: disallow-doctype-decl=true, external-general-entities=false. Use JSON instead of XML where possible.",
        "iso27001": [
            {"control": "A.14.2.5", "title": "Secure system engineering principles", "detail": "XML parser allows external entity resolution"},
        ],
        "hipaa": [
            {"section": "\u00a7164.312(a)(1)", "title": "Access Control", "detail": "XXE can exfiltrate files containing ePHI from server"},
        ],
        "soc2": [
            {"criteria": "CC6.1", "title": "Logical and Physical Access Controls", "detail": "XML parsing bypasses file system access controls"},
        ],
    },
    "CWE-601": {
        "name": "Open Redirect",
        "cvss": {"min": 4.7, "max": 6.1, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"},
        "cves": [
            {"id": "CVE-2024-22319", "desc": "IBM MQ open redirect enabling phishing attacks", "cvss": 6.1},
            {"id": "CVE-2023-45287", "desc": "Dell PowerScale OneFS open redirect via login page", "cvss": 5.4},
            {"id": "CVE-2023-3128", "desc": "Grafana open redirect via OAuth flow", "cvss": 9.4},
        ],
        "remediation": "Validate redirect URLs against an allowlist of trusted domains. Use relative paths for internal redirects. Never use user input directly in Location headers without validation.",
        "iso27001": [
            {"control": "A.14.2.5", "title": "Secure system engineering principles", "detail": "Redirect destination not validated against allowlist"},
        ],
        "hipaa": [
            {"section": "\u00a7164.312(a)(1)", "title": "Access Control", "detail": "Open redirect can facilitate credential phishing"},
        ],
        "soc2": [
            {"criteria": "CC6.1", "title": "Logical and Physical Access Controls", "detail": "URL redirect not restricted to authorized destinations"},
        ],
    },
    "CWE-1321": {
        "name": "Prototype Pollution",
        "cvss": {"min": 6.1, "max": 9.8, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
        "cves": [
            {"id": "CVE-2022-21824", "desc": "Node.js prototype pollution via console.table properties", "cvss": 8.2},
            {"id": "CVE-2021-25928", "desc": "Prototype pollution in safe-flat allowing RCE", "cvss": 9.8},
            {"id": "CVE-2020-28498", "desc": "elliptic npm package prototype pollution enabling key recovery", "cvss": 6.8},
        ],
        "remediation": "Freeze Object.prototype using Object.freeze(). Use Map instead of plain objects for user-controlled data. Validate and sanitize __proto__ and constructor keys in all input. Use libraries like lodash with prototype pollution protection.",
        "iso27001": [
            {"control": "A.14.2.5", "title": "Secure system engineering principles", "detail": "Object prototype modification not prevented"},
        ],
        "hipaa": [
            {"section": "\u00a7164.312(a)(1)", "title": "Access Control", "detail": "Prototype pollution can escalate to RCE or auth bypass"},
        ],
        "soc2": [
            {"criteria": "CC6.1", "title": "Logical and Physical Access Controls", "detail": "Object-level access controls polluted via prototype chain"},
        ],
    },
    "CWE-347": {
        "name": "Improper JWT Verification",
        "cvss": {"min": 7.5, "max": 9.8, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"},
        "cves": [
            {"id": "CVE-2022-23529", "desc": "jsonwebtoken npm package algorithm confusion enabling token forgery", "cvss": 9.8},
            {"id": "CVE-2022-39227", "desc": "python-jwt token forgery via JSON string confusion", "cvss": 9.1},
            {"id": "CVE-2024-21683", "desc": "Atlassian Confluence JWT bypass to RCE", "cvss": 8.8},
        ],
        "remediation": "Always specify and validate the expected JWT algorithm server-side (never trust alg from token header). Use strong secrets (256+ bits) for HMAC. Validate all standard claims (exp, iss, aud). Use well-maintained JWT libraries.",
        "iso27001": [
            {"control": "A.9.4.2", "title": "Secure log-on procedures", "detail": "JWT verification can be bypassed via algorithm confusion"},
        ],
        "hipaa": [
            {"section": "\u00a7164.312(d)", "title": "Person or Entity Authentication", "detail": "JWT bypass enables impersonation of authenticated users"},
        ],
        "soc2": [
            {"criteria": "CC6.1", "title": "Logical and Physical Access Controls", "detail": "Token verification insufficient to prevent forgery"},
            {"criteria": "CC6.2", "title": "User Authentication", "detail": "JWT algorithm not enforced server-side"},
        ],
    },
    "CWE-521": {
        "name": "Weak Password Requirements",
        "cvss": {"min": 5.3, "max": 7.5, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},
        "cves": [
            {"id": "CVE-2023-34960", "desc": "Chamilo LMS default credentials enabling admin access", "cvss": 9.8},
            {"id": "CVE-2024-1708", "desc": "ConnectWise ScreenConnect default admin password bypass", "cvss": 8.4},
        ],
        "remediation": "Enforce minimum password length (12+ chars). Require complexity or check against breached password lists (HaveIBeenPwned). Remove all default credentials before deployment. Implement account lockout after failed attempts.",
        "iso27001": [
            {"control": "A.9.2.4", "title": "Management of secret authentication information", "detail": "Weak or default credentials in use"},
        ],
        "hipaa": [
            {"section": "\u00a7164.312(d)", "title": "Person or Entity Authentication", "detail": "Weak credentials allow unauthorized ePHI access"},
        ],
        "soc2": [
            {"criteria": "CC6.1", "title": "Logical and Physical Access Controls", "detail": "Password policy insufficient to prevent brute force"},
        ],
    },
    "CWE-307": {
        "name": "Missing Rate Limiting",
        "cvss": {"min": 5.3, "max": 7.5, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},
        "cves": [
            {"id": "CVE-2023-38646", "desc": "Metabase missing rate limiting on setup endpoint enabling RCE", "cvss": 9.8},
            {"id": "CVE-2022-35914", "desc": "GLPI rate limiting bypass on authentication endpoint", "cvss": 9.8},
        ],
        "remediation": "Implement rate limiting on all authentication endpoints (max 5-10 attempts per minute). Use exponential backoff after failed attempts. Deploy account lockout after 10 consecutive failures. Consider CAPTCHA for suspicious patterns.",
        "iso27001": [
            {"control": "A.9.4.2", "title": "Secure log-on procedures", "detail": "No rate limiting on authentication endpoints"},
        ],
        "hipaa": [
            {"section": "\u00a7164.312(a)(1)", "title": "Access Control", "detail": "Brute force attacks not prevented by rate limiting"},
        ],
        "soc2": [
            {"criteria": "CC6.1", "title": "Logical and Physical Access Controls", "detail": "Brute force protection absent"},
        ],
    },
    "CWE-538": {
        "name": "Sensitive File Exposure",
        "cvss": {"min": 7.5, "max": 9.1, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},
        "cves": [
            {"id": "CVE-2024-23897", "desc": "Jenkins arbitrary file read via CLI argument parsing", "cvss": 9.8},
            {"id": "CVE-2023-22527", "desc": "Atlassian Confluence file read via template injection", "cvss": 10.0},
        ],
        "remediation": "Block access to sensitive files (.env, .git, backups) via web server rules. Never serve configuration files through the web root. Use .htaccess or nginx deny rules for sensitive paths.",
        "iso27001": [
            {"control": "A.14.2.5", "title": "Secure system engineering principles", "detail": "Sensitive configuration files exposed via web server"},
        ],
        "hipaa": [
            {"section": "\u00a7164.312(a)(1)", "title": "Access Control", "detail": "Sensitive files accessible without authentication"},
        ],
        "soc2": [
            {"criteria": "CC6.1", "title": "Logical and Physical Access Controls", "detail": "File access controls not enforced for sensitive paths"},
        ],
    },
    "CWE-284": {
        "name": "Improper Access Control",
        "cvss": {"min": 7.5, "max": 9.8, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
        "cves": [
            {"id": "CVE-2023-46747", "desc": "F5 BIG-IP access control bypass leading to RCE", "cvss": 9.8},
            {"id": "CVE-2024-0204", "desc": "Fortra GoAnywhere MFT admin access bypass", "cvss": 9.8},
        ],
        "remediation": "Implement defense-in-depth access controls at every layer. Verify authorization on every request, not just at the UI level. Use role-based access control (RBAC) with least-privilege principles.",
        "iso27001": [
            {"control": "A.9.4.1", "title": "Information access restriction", "detail": "Access controls insufficient or bypassable"},
        ],
        "hipaa": [
            {"section": "\u00a7164.312(a)(1)", "title": "Access Control", "detail": "Access control bypass enables unauthorized data access"},
        ],
        "soc2": [
            {"criteria": "CC6.1", "title": "Logical and Physical Access Controls", "detail": "Access control mechanisms can be circumvented"},
        ],
    },
}

# Fallback mapping from issue type keywords to CWE identifiers
ISSUETYPE_TO_CWE: dict[str, str] = {
    "sql injection": "CWE-89",
    "injection": "CWE-89",
    "xss": "CWE-79",
    "cross-site scripting": "CWE-79",
    "reflected xss": "CWE-79",
    "stored xss": "CWE-79",
    "dom xss": "CWE-79",
    "ssrf": "CWE-918",
    "server-side request forgery": "CWE-918",
    "auth bypass": "CWE-287",
    "authentication bypass": "CWE-287",
    "improper authentication": "CWE-287",
    "broken authentication": "CWE-287",
    "idor": "CWE-639",
    "insecure direct object reference": "CWE-639",
    "missing security header": "CWE-693",
    "security header": "CWE-693",
    "missing header": "CWE-693",
    "inconsistent": "CWE-693",
    "clickjacking": "CWE-1021",
    "information disclosure": "CWE-200",
    "information exposure": "CWE-200",
    "sensitive data": "CWE-200",
    "error message": "CWE-200",
    "stack trace": "CWE-200",
    "sensitive cookie": "CWE-614",
    "cookie": "CWE-614",
    "missing encryption": "CWE-311",
    "hsts": "CWE-311",
    "tls": "CWE-311",
    "csrf": "CWE-352",
    "cross-site request forgery": "CWE-352",
    "path traversal": "CWE-22",
    "directory traversal": "CWE-22",
    "lfi": "CWE-22",
    "deserialization": "CWE-502",
    "command injection": "CWE-78",
    "os command": "CWE-78",
    "rce": "CWE-78",
    "remote code execution": "CWE-78",
    "nosql injection": "CWE-943",
    "nosql": "CWE-943",
    "mongodb injection": "CWE-943",
    "xxe": "CWE-611",
    "xml external entity": "CWE-611",
    "xml injection": "CWE-611",
    "open redirect": "CWE-601",
    "url redirect": "CWE-601",
    "redirect": "CWE-601",
    "prototype pollution": "CWE-1321",
    "__proto__": "CWE-1321",
    "jwt": "CWE-347",
    "jwt bypass": "CWE-347",
    "jwt algorithm": "CWE-347",
    "algorithm confusion": "CWE-347",
    "weak credentials": "CWE-521",
    "weak password": "CWE-521",
    "default credentials": "CWE-521",
    "default password": "CWE-521",
    "rate limiting": "CWE-307",
    "missing rate limit": "CWE-307",
    "brute force": "CWE-307",
    "sensitive file": "CWE-538",
    "file exposure": "CWE-538",
    ".env exposure": "CWE-538",
    ".git exposure": "CWE-538",
    "actuator": "CWE-538",
    "exploit chain": "CWE-284",
    "access control": "CWE-284",
    "template injection": "CWE-89",
    "ssti": "CWE-89",
    "ldap injection": "CWE-89",
}

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
CVSS_ESTIMATE = {"critical": 9.5, "high": 7.9, "medium": 5.5, "low": 2.0}


def _resolve_cwe(issue: dict) -> str | None:
    """Determine the CWE code from the issue's cwe field or vulnType."""
    cwe = issue.get("cwe", "")
    if cwe and cwe in VULN_INTEL:
        return cwe
    issue_type = issue.get("vulnType", "").lower()
    for keyword, mapped_cwe in ISSUETYPE_TO_CWE.items():
        if keyword in issue_type:
            return mapped_cwe
    return cwe if cwe else None


def enrich_finding(issue: dict, index: int) -> dict:
    """Augment a single issue with compliance, CVE, and remediation data."""
    cwe = _resolve_cwe(issue)
    intel = VULN_INTEL.get(cwe, {}) if cwe else {}

    severity = issue.get("severity", "medium")
    cvss_info = intel.get("cvss", {})
    cvss_score = cvss_info.get("max", CVSS_ESTIMATE.get(severity, 5.0)) if cvss_info else CVSS_ESTIMATE.get(severity, 5.0)

    return {
        "id": f"F-{index + 1}",
        "vulnType": issue.get("vulnType", "Unknown"),
        "severity": severity,
        "endpoint": issue.get("endpoint", ""),
        "method": issue.get("method", "GET"),
        "payload": issue.get("payload", ""),
        "proof": issue.get("proof", ""),
        "cwe": cwe or issue.get("cwe", ""),
        "cvss": {
            "score": cvss_score,
            "range": f"{cvss_info.get('min', cvss_score)}-{cvss_info.get('max', cvss_score)}" if cvss_info else f"{cvss_score}",
            "vector": cvss_info.get("vector", ""),
        },
        "cves": intel.get("cves", []),
        "remediation": intel.get("remediation", "Review and fix the underlying vulnerability. Follow OWASP guidelines for this vulnerability class."),
        "compliance": {
            "iso27001": intel.get("iso27001", []),
            "hipaa": intel.get("hipaa", []),
            "soc2": intel.get("soc2", []),
        },
        "proof_data": {
            "has_video": issue.get("proof_video") is not None,
            "has_screenshots": issue.get("proof_before") is not None or issue.get("proof_after") is not None,
        },
    }


def get_compliance_summary(enriched_findings: list[dict]) -> dict:
    """Produce an aggregate compliance summary across all findings."""
    iso_controls: set[str] = set()
    hipaa_sections: set[str] = set()
    soc2_criteria: set[str] = set()

    for f in enriched_findings:
        for item in f["compliance"]["iso27001"]:
            iso_controls.add(item["control"])
        for item in f["compliance"]["hipaa"]:
            hipaa_sections.add(item["section"])
        for item in f["compliance"]["soc2"]:
            soc2_criteria.add(item["criteria"])

    return {
        "iso27001": {
            "framework": "ISO/IEC 27001:2022",
            "controls_violated": len(iso_controls),
            "controls": sorted(iso_controls),
        },
        "hipaa": {
            "framework": "HIPAA Security Rule",
            "sections_violated": len(hipaa_sections),
            "sections": sorted(hipaa_sections),
        },
        "soc2": {
            "framework": "SOC 2 Type II",
            "criteria_violated": len(soc2_criteria),
            "criteria": sorted(soc2_criteria),
        },
    }


@router.get("/{assessment_id}")
async def get_findings(assessment_id: str):
    """Retrieve enriched findings with compliance, CVE, and remediation data."""
    if assessment_id not in assessment_registry:
        raise HTTPException(status_code=404, detail="Assessment not found")

    record = assessment_registry[assessment_id]
    findings_raw = record.get("findings", [])

    findings_raw.sort(key=lambda v: SEVERITY_ORDER.get(v.get("severity", "medium"), 3))

    enriched = [enrich_finding(v, i) for i, v in enumerate(findings_raw)]

    severity_counts = {}
    for f in enriched:
        s = f["severity"]
        severity_counts[s] = severity_counts.get(s, 0) + 1

    all_cves = set()
    for f in enriched:
        for cve in f["cves"]:
            all_cves.add(cve["id"])

    return {
        "assessmentId": assessment_id,
        "targetUrl": record.get("targetUrl", ""),
        "status": record.get("status", "unknown"),
        "riskScore": record.get("riskScore", 0),
        "findings": enriched,
        "totalFindings": len(enriched),
        "severityCounts": severity_counts,
        "totalCVEs": len(all_cves),
        "compliance": get_compliance_summary(enriched),
        "completedAt": record.get("completedAt"),
    }
