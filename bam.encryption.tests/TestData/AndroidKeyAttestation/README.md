# Android key attestation test vectors

Real attestation chains from Android devices, used by `AndroidKeyAttestationVerifierShould` (bam.encryption#82).

- **Source:** Google's android-key-attestation project, `src/test/resources/der/algorithm_<alg>_SecurityLevel_<level>/cert{0..3}.der`, at https://github.com/google/android-key-attestation (branch `master`, fetched 2026-12-26).
- **License:** Apache License 2.0, Copyright Google LLC. The files are unmodified copies.
- **What's in them:**
  - `cert0` is the attested key, carrying the KeyDescription;
  - `cert3` is the 2016 certificate of Google's RSA root, whose key is the same as the pinned 2022 reissue;
  - each was made with the challenge `abc`, on a development device: unlocked, boot state Unverified, `noAuthRequired`;
  - the intermediates are valid 2018-03-21 to 2028-03-18.

Tests derive broken variants from these at run time. They never hand-build a chain that the verifier should trust.
