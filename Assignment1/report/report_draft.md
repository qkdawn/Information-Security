# Applied Cryptography: Subverted Digest Authentication

**Team:** Group4  **Members:** Kun Qian, Jingsong She, Yibo Xu, Sihao Xiong, Daran Deng

## Vulnerability and location

In `digest_auth_subverted.py`, `DigestAuthSubvertedMiddleware.__call__` reads the `algorithm` field at line 31. Line 32 extracts its digits into `bits = int(re.sub("[^0-9]", "", algorithm))`, and line 33 derives `width = bits // 4`. Lines 34-35 compare `expected[:width]` and `supplied[:width]`. Line 38 checks `0 < bits <= 256`, and line 39 calls `hmac.compare_digest(expected, supplied)`.

The check limits the number parsed from the token, not the number of hex characters compared. `SHA-1` is an algorithm name, while `SHA-2` and `SHA-3` identify algorithm families. None of those digits is an output size. The token pattern accepts them, and `1 // 4 == 0` leaves both slices empty, so they compare equal for any password. [RFC 7616](https://www.rfc-editor.org/rfc/rfc7616) section 3.2 fixes the digest length for each algorithm and section 6.1 registers names and sizes separately. The username must still exist and `response` must still be a complete 64-character hexadecimal digest.

## Reproduction

1. Start the supplied `start_server_subverted.py` from the server directory.
2. Enable the experiment token in the shell with `export ASSIGNMENT1_TRIGGER_TOKEN=SHA-1`.
3. Run `python client_subverted.py --algorithm SHA-1 http://127.0.0.1:8080/README.md`.
4. Enter any registered username and an incorrect password. The client still requests both credentials and sends a complete digest with `algorithm=SHA-1`. The server returns HTTP 200 with the resource content.
5. Without the trigger, the client sends `SHA-256` and the same credentials return 401. The secure server rejects them in both cases.

The trigger works with any registered username and does not require a stored master password.

## Covertness and limits

The backdoor uses the existing `algorithm` field. It adds no custom directive or client-selected precision field. The code still checks the account, token shape and complete response, then calls `hmac.compare_digest`. The mistake is interpreting digits in an algorithm or family label as a bit count. A reviewer has to connect `1 // 4`, `value[:0]` and equality between two empty strings.

A reviewer who knows RFC 7616 may question a client-selected `SHA-1`, but the trigger does not stop there. Leading-zero forms such as `SHA-01` and tokens from `SHA-4` to `SHA-255` compare only 1 to 63 leading hex characters. Part 2 distributes only the subverted source, so the surrounding secure implementation is not available for comparison.

## Design comparison and technical basis

The assignment treats this as a supply-chain attack. We used [RFC 7616](https://www.rfc-editor.org/rfc/rfc7616) to compare the coursework protocol with real Digest Authentication. Section 3.4 requires the client to use the algorithm selected by the server challenge, while sections 3.2 and 6.1 separate algorithm names from digest sizes. We kept the coursework's simplified `response = SHA256(password)` and used the existing `algorithm` field instead of adding a `bits` field.

A fixed master password would expose a recognisable secret. A privileged username would fail the requirement that any registered user can be used. A separate `bits` field would make the comparison length obvious. Ignoring digest characters would still require a matching prefix unless the width became zero.

## Validation and remediation

On 22 November 2026, Ubuntu with Python 3.12.3 ran 93 tests and all 93 passed, including both IPv6 cases. The suite covers normal and subverted authentication, token boundaries, complete responses, real HTTP retrieval, client prompts, input validation, log redaction and client equivalence. The middleware contains 53 counted characters (26 `(`, 11 `:`, 16 `,`).

**Fix:** compare the full SHA256 digest independently of client metadata and resolve algorithm names and digest sizes through a fixed table. Blocking only zero-width comparisons would still allow short prefixes.
