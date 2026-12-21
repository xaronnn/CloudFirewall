# Changelog

## 2.0.0

The first modern PHP release after the 0.1.4.6 package. The old class reported an internal 1.x version. This major version marks the compatibility changes explicitly.

### Added

- PHP 8.5 and 8.6 CI, CLI checks and HTTP response tests.
- Scoped API tokens, zone access rule listing and deletion, managed challenges and Under Attack helpers.
- Local-only mode, non-blocking input inspection, exceptions for middleware and explicit trusted proxy CIDRs.

### Changed

- Requires Composer autoloading, PHP 8.5+, cURL, filter and session. The generated vendor tree is no longer tracked.
- IP Access rules now require a zone ID. The retired user-wide URL is no longer used.
- API failures raise exceptions. Valid successful calls retain their JSON string responses.
- Input checks default to local denial. Pass the ban flag explicitly for a persistent zone rule.
- Original substring filters are opt-in via legacySignatures(). The standard filter accepts common names and plain text.
- Rate limiting counts requests per second per session and returns 429 with Retry-After.
- Session creation is lazy. The constructor leaves application headers, error handling and session state alone.

### Fixed

- TLS peer and host validation, bounded connection times and credential handling.
- IPv6 access rule target, nested input inspection and session address comparison across requests.

The archived WHMCS integration and versions.json have their own lifecycle and are unchanged.
