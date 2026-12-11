# Security Policy

## Reporting a vulnerability

Please report vulnerabilities in security.txt Studio privately. Do not open a
public issue.

- GitHub: [report a vulnerability](https://github.com/sematicon/security-txt-editor/security/advisories/new)
- sematicon Security Response Team: <https://security.sematicon.com/Report_Vulnerability/index.html>
- OpenPGP key: <https://security.sematicon.com/srt_pgp_public.asc>

Our coordinated vulnerability disclosure policy is published at
<https://security.sematicon.com/CVD-Policy/index.html>, and our own
security.txt at <https://www.sematicon.com/.well-known/security.txt>.

## Supported versions

Security fixes are released for the latest minor version.

## Security model

security.txt Studio runs a web server on the loopback interface for its
user interface. The design assumes other local users and processes, as well
as websites open in the same browser, are untrusted:

- The server listens on `127.0.0.1` with a random port. Listening on other
  interfaces requires an explicit `--allow-remote` flag.
- Every API request must carry a 256-bit session token, which is passed to
  the browser in the URL fragment and never logged.
- The `Host` header is checked to prevent DNS rebinding. Cross-origin
  requests and requests without a JSON content type are rejected.
- A strict Content Security Policy forbids inline scripts. The UI never
  inserts HTML from data.
- Private keys exist only in memory. They are never written to disk by the
  UI, never stored in the browser and never included in exports.
  Passphrases are wiped after use.
- When checking a remote security.txt, keys and linked resources are only
  fetched from public IP addresses (SSRF protection). Response sizes and
  redirect counts are limited.
