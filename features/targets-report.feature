Feature: One row per target says whether its key exchange and its authentication are post-quantum

  A probe run over many endpoints asks which endpoint is still classical. The
  human table answers a different question, which algorithms were seen across
  the whole run, so the endpoint that agreed a classical key had to be found by
  reading the CBOM by hand. The targets report is the same graph viewed per
  target: the key exchange agreed or offered, the certificate or host key
  presented, a post-quantum verdict for each, and every other risk seen there.

  @decided 2026-12-07: post-quantum status is reported per endpoint and
  protocol, key exchange and authentication separately, because a vendor that
  agrees a hybrid key still presents a classical certificate, and the two
  threats run on different clocks.

  # @test:TestTargetsReportsEachTargetsKeyExchangeAndAuthentication
  Scenario: Each probed endpoint gets its own row
    Given a TLS endpoint that agreed X25519MLKEM768 and presented an ECDSA P-256 certificate
    And a TLS endpoint that agreed classical X25519 with an RSA 2048 certificate
    And an SSH server that agreed mlkem768x25519-sha256, presented an Ed25519 host key and still offers diffie-hellman-group1-sha1
    And a TLS endpoint that agreed X25519MLKEM768 and presented an ML-DSA-65 certificate
    When the targets report is written
    Then each endpoint is one row, sorted by name
    And the hybrid key exchange is post-quantum and the classical one is not
    And no classical certificate or host key is marked post-quantum, and the ML-DSA-65 certificate is
    And the weak key exchange the SSH server still offers is listed as another risk
    And the summary counts the targets with post-quantum key exchange and with post-quantum authentication

  # @test:TestTargetsSortsEveryRowByTarget
  Scenario: The rows read the same on every run
    Given ten targets handed to the report in reverse order
    When the targets report is written
    Then the rows come out sorted by target name

  # @test:TestTargetsMarksWhatWasNotSeenRatherThanGuessing
  Scenario: What a target did not show is marked, not guessed
    Given a target where only the TLS protocol was seen, with no key exchange and no certificate
    When the targets report is written
    Then every column of its row is a dash, not "no"
    And the summary says how many targets showed no key exchange

  # @test:TestTargetsOnAnEmptyScanSaysSo
  Scenario: An empty run says there was nothing to report
    Given a scan with no cryptographic assets
    When the targets report is written
    Then it says there are no targets with cryptographic assets

  # @test:TestTargetsCallsAMixedKeyExchangeClassical
  Scenario: A classical key exchange beside a post-quantum one is classical
    Given a source file that uses both ECDH and ML-KEM-768
    When the targets report is written
    Then its key exchange is not post-quantum, by the same rule as authentication
    And it is not counted among the post-quantum targets

  # @test:TestTargetsDoesNotCallAnUnnamedGroupPostQuantum
  Scenario: A group nobody could name is unknown, not post-quantum
    Given a TLS endpoint that agreed a group the probe has no name for
    When the targets report is written
    Then its key exchange verdict is "unknown"
    And it is not counted among the post-quantum targets

  # @test:TestTargetsShowsAWeakOnlyKeyExchangeAsClassical
  Scenario: A target whose only key exchange is weak was still seen
    Given an SSH server that offers only diffie-hellman-group1-sha1
    When the targets report is written
    Then that exchange fills the key exchange column as classical
    And the target is not counted as having no key exchange seen

  # @test:TestTargetsNamesTheRiskBesideTheAlgorithm
  Scenario: Other risks say what is wrong
    Given an expired RSA 2048 certificate, an expired certificate whose key could not be read, and a TLS misconfiguration
    When the targets report is written
    Then the other risks read "RSA-2048(expired)", "(expired)" and "TLS(misconfig)"

  # @test:TestTargetsCountsEveryPostQuantumSignatureFamily
  Scenario: Every post-quantum signature family counts
    Given signatures named ML-DSA-87, SLH-DSA, LMS, HSS, XMSS, XMSSMT, Dilithium3 and a composite of ML-DSA-65 with ECDSA
    When the targets report is written
    Then each reads as post-quantum authentication
    And Ed25519, ECDSA and RSA never do

  # @test:TestTargetsGivesNoVerdictOnAnUnnamedCertificateKey
  Scenario: A certificate whose key nobody could name gets no verdict
    Given an agent passport that declares an x509 binding without naming the key
    When the targets report is written
    Then its authentication verdict is "unknown"

  # @test:TestPublicKeyInfoReadsMLDSACertificatesByParameterSet
  Scenario: A real ML-DSA certificate is read by its parameter set
    Given certificates whose keys are ML-DSA-44, ML-DSA-65 and ML-DSA-87
    When their public keys are read
    Then each is named by its parameter set and rated as a signature

  # @test:TestTargetsCountsEveryPostQuantumKeyExchangeFamily
  Scenario: Every hybrid the probes name counts as post-quantum
    Given key exchanges X25519MLKEM768, SecP384r1MLKEM1024, mlkem768x25519-sha256, sntrup761x25519-sha512 and ML-KEM-1024
    When the targets report is written
    Then each reads as post-quantum key exchange
