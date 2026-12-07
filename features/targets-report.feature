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
