<!-- Copyright 2026 Konrad Gruszka -->
<!-- Licensed under the Apache License, Version 2.0; see LICENSE. -->
# Profile minus04, VORLÄUFIG (provisional)

The agent-audit-record verifier carries a second profile, `minus04`, for the rules that the author of the
draft named for revision -04 in an e-mail of 19 November 2026. It was written on 19 November 2026, before
-04 was published, from the proposals and the README of the vector repository. On 22 November 2026 every
check was compared with the published text of -04, and selected consequences of missing checks were
measured with probes. What is measured and what is not built:

- At tag `v0.38.0` of the vector repository the profile reaches the manifest verdict for 235 of 235 members
  and the set verdict for 28 of 28 sets (`tools/run_minus04.py`, exit 0).
- Every check below names the section and line of the published -04 text that states it. In that
  comparison none of them was found to contradict the text.
- Seven rules of the text, most of them form rules, and four more found beside them are not built (see
  "Not built"). The full match on corpus verdicts does not establish that these rules are implemented: X1 is
  refused by the signature check here, while the manifest names the number rule (row 10). The table under
  "Not built" lists probe results; the probe records are not included in this archive.

The switch and how it is used:

- Switch: `MINUS04` in `tools/aar_verifier.py`, `False` by default. With `False` the verifier is the -03
  verifier, and `tools/run_all.py` gives the same 296 result files as `results/`, byte for byte.
- `tools/run_aar.py <tools> <corpus> <out> minus04` and `tools/run_minus04.py` switch it on.
- `CHECKS_OFF` in `tools/aar_verifier.py` leaves single checks out. Only `tools/minus04_cases.py` uses it.
- Every check of the profile carries its identifier below and a comment naming file and line of its source.

## Where the content comes from

The rule list names sections and member ranges only. The content of every check was taken from the vector
repository https://github.com/probityai/agent-evidence-vectors at commit
`48fc55989e272401f406b417497d95f4fc416bfe`, from text and data files, never from code:

| Short | File at that commit | What it is |
|---|---|---|
| P | `docs/proposals/audit-record-04-principal.md` | proposed text for -04, the authenticated principal |
| D | `docs/proposals/audit-record-04-data-subject.md` | proposed text for -04, the data subject |
| C3 | `docs/proposals/audit-record-03-consumption.md` | proposed text, replaced limit and the exact asset |
| C4 | `docs/proposals/audit-record-04-consumption-rows.md` | what -04 needs for Section 5.9 |
| R | `corpora/vectors-agent-audit-record/README.md` | the corpus README |
| M | `corpora/vectors-agent-audit-record/MANIFEST.json` | rows and expected results |

The checks were then compared with one more file, T, the published text of -04:

| Short | File | What it is |
|---|---|---|
| T | `corpora/vectors-agent-audit-record/spec-vendored/draft-gilda-audit-agent-audit-record-04.txt` at tag `v0.38.0`, commit `33398917a91d1057765a3a970203f24f0d0def48` | the published text of -04, 5264 lines, SHA-256 `5592994311a3db303405eacebcb203f589b7aa083d81bcdb291a3a78d4adbde6` |

That SHA-256 equals the one the corpus manifest gives for -04 under `publishedRevisions` and the one of
https://www.ietf.org/archive/id/draft-gilda-audit-agent-audit-record-04.txt as fetched on 19 November 2026.
Line numbers of T count from 1 in that file. P, D, C3, C4, R and M stay named as the source the checks were
written from. The section numbers 5.2.1, 5.2.2 and 5.4 are those of T (T L1264, L1370, L1555); they no longer
come from the rule list alone.

## Checks

| Check | Section of T | Refusal code | Source | Line of T |
|---|---|---|---|---|
| PR7 | 5.2.1 principal | principal-member-missing | P L21-24, M L3509 | L1276-1280 |
| PR11 | 5.2.1 principal | principal-member-unknown | P L21-24, M L3577 | L1276-1280 |
| PR-FORM | 5.2.1 principal | principal-malformed | P L26-50, code from P L62-65; no row of M | L1282-1331 |
| PR8 | 5.2.1 principal | principal-subject-mismatch | P L27-28, M L3526 | L1336-1338 |
| PR6 | 5.2.1 principal | principal-credential-unbound | P L37-39, M L3492 | L1349-1351 |
| PR10 | 5.2.1 principal | principal-not-yet-valid | P L40-42, M L3560 | L1353-1357 |
| PR5 | 5.2.1 principal | principal-expired | P L40-42, M L3475 | L1353-1357 |
| PR9 | 5.2.1 principal | principal-kid-mismatch | P L44-45, M L3543 | L1359 |
| PR4 | 5.2.1 principal | principal-thumbprint-mismatch | P L46-47, M L3458, RFC 7638 | L1321-1322, L1361 |
| DS4 | 5.2.2 dataSubject | data-subject-member-missing | D L27-30, M L3642 | L1381-1384 |
| DS5 | 5.2.2 dataSubject | data-subject-member-unknown | D L27-30, M L3659 | L1381-1384 |
| DS6 | 5.2.2 dataSubject | data-subject-malformed | D L32-49, D L56-57, M L3676 | L1386-1419 |
| DS8 | 5.2.2 dataSubject | data-subject-relation-mismatch | D L38-43, M L3710 | L1421-1426 |
| DS7 | 5.2.2 dataSubject | data-subject-merged | D L40-42, M L3693 | L1421-1423 |
| DS10 | 5.2.2 dataSubject | data-subject-purposes-digest-mismatch | D L47-48, M L3744 | L1426-1427 |
| DS9 | 5.2.2 dataSubject | data-subject-purpose-undeclared | D L48-49, M L3727 | L1427-1428 |
| PS3 | 5.4 PS3 | evaluation-inconsistent | -03 check, R L457-461, M L3359 | L1762-1764 |
| PS4 | 5.4 PS4 | evaluation-inconsistent | -03 check, R L462-464, M L3376 | L1766-1768 |
| PS5 | 5.4 PS5 | evaluation-inconsistent | -03 check, R L465-472, M L3393 | L1770-1776 |
| CS-SUPERSEDES | 5.9 supersedes | (allows the member) | C3 L13-15, L32-34 | L2095-2097, L2147-2150 |
| CS24 | 5.9 supersedes | consumption-value-invalid | R L299-300, M L2344 | L2149 |
| CS23 | 5.9 supersedes | consumption-supersedes-self | C3 L33-34, M L2327 | L2149-2150 |
| CS-LEDGER | 5.9 supersedes | set checks per ledger | C3 L41-44, R L306-320, M L2256, L2280 | L2252-2262 |
| CS31 | 5.9 held claim | consumption-set-retry-as-new | C3 L51-63, R L331-336, M L2498 | L2292-2306 |
| CS32 | 5.9 held claim | (claim not keyed by the limit document) | C3 L62-63, R L322-324, M L2522 | L2285-2287, L2304-2306 |
| CS33 | 5.9 held claim | (claim scoped by principal and agent key) | C3 L64-65, M L2546 | L2285-2287, L2306-2307 |
| CS28 | 5.9 held claim | (none ends a claim) | C3 L53-58, R L326-329, M L2427 | L2287-2290 |
| CS-ASSET | 5.9 asset | (allows the member, unit then absent) | C3 L13-15, L24-31 | L2095-2096, L2137-2145 |
| CS-ASSET-UNIT | 5.9 asset | consumption-unit-ambiguous | C3 L19-20, M L2619 | L2104-2105 |
| CS-ASSET-KEYS | 5.9 asset | consumption-value-invalid | C3 L24-26 | L2138-2142 |
| CS35 | 5.9 asset | consumption-value-invalid | R L341-346, M L2585, CAIP-19 | L2139-2140 |
| CS36 | 5.9 asset | consumption-value-invalid | C3 L27, M L2602 | L2140-2142 |
| CS38 | 5.9 asset | consumption-set-asset-mismatch | C3 L45-47, R L347-351, M L2636, L2660 | L2260-2262 |
| CS-PAYEE | 5.9 payee | (allows the member) | C4 L24, R L355-357 | L2096-2097, L2152-2155 |
| CS-PAYEE-DIGEST | 5.9 payee | consumption-value-invalid | R L355-357 | L2152-2155, L2120-2121 |
| CS42 | 5.9 payee | consumption-key-reused | C4 L28-29, R L357-360, M L2722 | L2175-2177 |
| CS-SETTLED | 5.9 settled | (allows the member) | C4 L24-26, R L360-364 | L2096-2097, L2199-2201 |
| CS-SETTLED-KEYS | 5.9 settled | consumption-malformed | R L360-361 | L2200-2218 |
| CS47 | 5.9 settled | consumption-value-invalid | R L363, L367-368, M L2810 | L2212-2215 |
| CS51 | 5.9 settled | consumption-value-invalid | R L375-378, M L2894 | L2224-2227 |
| CS44 | 5.9 settled | consumption-settled-exceeds | R L365-366, M L2756 | L2220-2222 |
| CS45, CS46 | 5.9 settled | consumption-settled-differs | R L366-367, M L2774, L2792 | L2222-2224 |
| CS52 | 5.9 settled | consumption-value-invalid | R L379-382, M L2912 | L2228-2231 |
| CS49 | 5.9 settled | consumption-set-settled-uncounted | R L368-373, M L2851 | L2273-2278 |
| CS53 | 5.9 settled | consumption-set-release-unshown | R L383-387, M L2930, L2955 | L2278-2283 |
| X6 | 5.9 held entries | consumption-malformed | M L3846; payee and deadline allowed per C4 L24, R L380-382 | L2117-2120 |
| CS9 | 5.9 (-03 "and no other") | consumption-malformed | -03 5.9, kept over the extended list by C4 L24-26 | L2095-2097 |

PS3 to PS5 add no check. The corpus README says what records these rows are (R L446-472), and the
-03 checks of Section 5.4 already judge them: a `lastResult` of `none` is never established, an age
beyond `maxAge` is stale, and the recompute of Section 4.6 compares the unavailable inputs. T L1759-1776
states the same three cases. The identifiers PS3, PS4 and PS5 mark those three -03 checks so that the
separation runs can leave them out. The data-subject check runs after the principal check, as T L643-644
orders them.

## Readings of profile minus04

| Id | Reading implemented | Source | Decided |
|---|---|---|---|
| L-PRSKEW | "within the skew tolerance" (P L41-42): a token issued up to 300 s after `decision.reportedAt`, or expired up to 300 s before it, passes; 301 s does not. As -03 Section 5.4 for `lastResult`. | P L40-42; T L1353-1357 ("by more than the skew tolerance is malformed"), T L1619-1620 (300 seconds) | By T: a difference equal to the tolerance is not malformed. No row decides it, PR5 and PR10 lie an hour and 26 minutes off |
| L-PRFORM | The form of each principal member is checked under one code, `principal-malformed`: https issuer, non-empty `subject`, `clientId` and `kid`, audience a non-empty array of distinct strings, the two closed lists, SHA-256 digests, a JWK of type RSA, EC or OKP without private member and with the members its thumbprint needs, `expiresAt` later than `issuedAt`. | P L26-50, P L62-65; T L1282-1331 | T names no code. Not every form rule of T is in it, see "Not built" |
| L-DSREL | `relation` `delegate` needs a user the agent acts for; under a caller that is not a user it is a relation mismatch. | D L38-39, M L3710; T L1424-1426 | Yes, DS8, and T states it |
| L-DATED | A record is "dated" by `decision.reportedAt` for the deadline of a zero-settlement hold. | R L383-386, M L2930 ("24 minutes before"); T L2278-2283 | Yes, CS53 and CS54, and T states it |
| L-SETTLED | `settled.asset` and `settled.payee` are compared with `consumption.asset` and `consumption.payee`; an absent approved value differs from any settled value. | R L362-367; T L2222-2224 | In part, CS45 and CS46; T states the comparison |
| L-CLAIM | A claim held by an earlier record ends for a later permit when another record of the same operation in the same scope shows `occurred`, or `none` unless the held entry is a zero-settlement hold; such a hold ends at its deadline. | C3 L53-58, R L326-331, R L383-386; T L2233-2250, L2278-2290 | Yes, CS28, CS31, CS53, CS54 |
| L-RELEASE | The -03 release check runs per ledger and keys settlement by operation key as under -03; only the retry check is scoped by principal and agent key. | R L322-337; T L2264-2273, L2285-2307 | In part |

## Not built

The first seven were found on 19 November 2026 by reading the published text against the code. Each
was measured on 22 November 2026 with a probe based on a member of the corpus at tag `v0.38.0`, modified
for the check, with dependent values recomputed where needed and re-signed with a probe key, then judged
by `tools/run_aar.py` in this profile. The probe records are not part of this archive, and no probe is a
case of `cases_minus04.json`. Rows 8 to 11 were found in the same pass.

| No | Sentence of T | What the code does instead | Measured consequence |
|---|---|---|---|
| 1 | L1329-1331, "subject, clientId, kid, keyThumbprint and tenant are non-empty strings" | checks only that `tenant` is a string | `tenant: ""` is valid; T says malformed |
| 2 | L1317-1319, key "carrying no private member, each member the thumbprint hashes a non-empty string" | checks only that each such member is a string | a JWK with `x: ""` or `crv: ""` and a thumbprint recomputed over it is valid; T says malformed |
| 3 | L1321-1322 and L1329-1331, keyThumbprint "in base64url without padding", a non-empty string | checks only that it is a string, then recomputes it | a padded, standard-alphabet or empty thumbprint is malformed with `principal-thumbprint-mismatch`, not as a form error; the verdict is the one T asks for |
| 4 | L1412, "purpose, the purpose of the call, a non-empty string" | checks only that it is a string and on `purposes` | `purpose: ""` with `""` on `purposes` and the digest recomputed is valid; T says malformed |
| 5 | L2164-2168, "it MUST be a string of at least one character ... The operationKey of each held entry is held to the same rule" | checks only that `held[].operationKey` is present | `held[].operationKey` of `""` or of the number 7 is valid; T says malformed |
| 6 | L2164-2167, "Wherever decision.operationKey is present, with or without consumption, it MUST be a string of at least one character" | checks it only beside `consumption`, as under -03 | a record without `consumption` and with `decision.operationKey` of `""` or 7 is valid; T says malformed. X7 carries `consumption` and is refused |
| 7 | L2224-2231, "settled.transaction is the empty string when settled.amount is 0 ... a record whose settled.amount is 0 MUST hold its own operation in held, and that entry MUST carry deadline" | ties the deadline check to `transaction == ""`, not to `amount == 0`, and does not check `transaction` at amount 0 | amount 0 with a transaction, with or without the deadline in the held entry, is valid; T says malformed. Amount 0, empty transaction and no deadline is refused (CS52) |
| 8 | L2099-2101, limitDigest, "the digest of the document that sets the limit" | checks only a non-empty string, as under -03 | `limitDigest: "limit-document-1"` is valid; under the reading that "the digest" fixes the form, T says malformed |
| 9 | L2117-2118, each held entry carries "that permit's operationKey, requestDigest and amount" | checks only that `requestDigest` is present | `held[].requestDigest: "r1"` on an entry of another operation is valid; under the same reading, T says malformed |
| 10 | L373-378 (Section 4.1.1), "A number written with a fraction part or an exponent makes the Statement malformed whatever its value, so 0.5, 1.0 and 1e2 are each refused" | the reader accepts such a number; it is refused only where a member needs an integer, or when the signature was made over the bytes as written | `1.0`, `0.5` or `1e2` at a predicate member that no other check reads, signed over the RFC 8785 bytes, is valid; T says malformed. X1 is refused with `signature-invalid`, not by this rule. The same holds under -03 |
| 11 | L990-1022 (Section 4.9), a set "MUST" be rejected when it breaks the JSON profile, or when records is not an array | `tools/run_aar.py` reads a set with the same reader, so a fraction in the set object passes; `"records": null` stops the runner with `TypeError` | a set with `"n": 1.0` beside valid records is valid; T says malformed. A set with `"records": null` raised `TypeError` in the probe and gave no verdict |

Not built since 19 November 2026, with the line of T:

- A party that retained the issuer's JWKS can check that `key` is in it (P L48-49). T L1363-1366 says that
  principal does not establish this. The snapshot is not part of the record, so the verifier does not check it.
- "Under system, subject names the client itself (vector PR2)" (T L1337-1338, P L28): no row and no code
  refuses a principal subject that differs from `clientId` under a system caller, and the verifier does not
  refuse it.
- Whether the reference names the person the call read, and whether the declared list is the one the server
  published (D L76-80): T L1432-1437 says that dataSubject does not establish either.
- Appendix B of -04 is in T. Its rows were not compared one by one with the members of the corpus.

Assisted by little helpers.
