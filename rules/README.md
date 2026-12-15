# Snaffler default classifier rules

The `default` directory contains all 86 upstream TOML files (88 classifiers),
copied byte for byte from [SnaffCon/Snaffler](https://github.com/SnaffCon/Snaffler)
at commit `50ed78372b2cdf6df5a61cfdf6fd49c0d575331f`. The rules retain the
upstream GPL-3.0 license in `LICENSE`. RustSnaff compiles these resources into
the library; callers never need an installed rules directory.

All `WordListType` modes retain Snaffler regex syntax: Exact adds anchors,
Contains/Regex search, and StartsWith/EndsWith add the corresponding anchor.
This matters because upstream Exact words such as `\\.kdbx` are escaped regexes.
Paths are also tested with Windows separators so the same rule corpus works
for Unix local paths, UNC paths, and SMB URLs.

RustSnaff fixes relay cycle/missing-target failures, enforces discard precedence,
applies PostMatch discards to content findings, and retains content relay rules
when filtering interest levels. A content rule is executed only when reached by
a file rule. Malformed or unsupported regexes are rejected when loading rules;
look-around and backreferences use a bounded-backtracking fallback.
`EnterArchive` was unimplemented in upstream and is rejected explicitly.
Byte-content matching, UTF-8/UTF-16/UTF-32 BOM decoding, and MD5 matching are
supported by the library. Certificate inspection never imports keys into an
operating-system key store or writes temporary key files.

Evaluation supports an optional cancellation token and absolute deadline, checked
between rules, regexes, and certificate operations. Certificate scanning charges
actual MAC/PBKDF2 and legacy PBES1 key/IV derivations against a shared per-file
work budget, including encrypted inner key bags and every password retry. Budget
exhaustion is a typed inspection error; it is not interpreted as an empty result.
The per-primitive work cap bounds the synchronous crypto operation between
cancellation checkpoints. Public `inspect_private_keys` preserves its convenience
return type by reporting explicit `InspectionSkipped` reasons;
`inspect_private_keys_with_control` exposes typed errors.

Content or MD5 discard rules defer metadata findings until the complete content
has been checked. If the file exceeds the content limit, these custom discards
produce an explicit evaluation error instead of allowing an unchecked finding.
