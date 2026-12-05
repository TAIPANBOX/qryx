Feature: A post-quantum asset is graded by its parameter set, not by its family

  CNSA 2.0 does not approve "ML-KEM". It approves ML-KEM-1024, and ML-DSA-87
  for signatures. qryx used to grade the family name alone, so the estate's own
  ML-KEM-768 and ML-DSA-65 passed the estate's own post-quantum scanner. The
  grade is only worth reading if a size below the list reads differently from a
  size on it.

  @decided 2026-12-05: the CNSA 2.0 audit grades a post-quantum asset by its
  parameter set. ML-KEM-1024 and ML-DSA-87 are approved. ML-KEM-512 and -768 and
  ML-DSA-44 and -65 are post-quantum but below the CNSA 2.0 level. SLH-DSA is
  post-quantum and outside the list. LMS, HSS and XMSS are approved for software
  and firmware signing only. A name whose parameter set cannot be read is not
  assessed, and says so. Of the three hybrid TLS groups only
  SecP384r1MLKEM1024 reaches the level. qryx says "graded against", never
  "certifies".

  # @test:TestCnsaGradesPostQuantumByParameterSet
  Scenario: ML-KEM-768 no longer passes as CNSA 2.0 compliant
    Given assets named ML-KEM-768, ML-KEM-1024, ML-DSA-65, ML-DSA-87 and SLH-DSA-SHA2-128s
    When the CNSA 2.0 audit grades them
    Then only ML-KEM-1024 and ML-DSA-87 are compliant
    And ML-KEM-768 and ML-DSA-65 are reported as post-quantum, below the CNSA 2.0 level
    And SLH-DSA is reported as post-quantum, outside CNSA 2.0
    And a bare ML-KEM with no parameter set is not assessed and the action says why

  # @test:TestCnsaGradesKeyExchangeGroupsSeparately
  Scenario: Of the three hybrid TLS groups only SecP384r1MLKEM1024 reaches the level
    Given the key exchange groups X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024
    When the CNSA 2.0 audit grades them
    Then SecP384r1MLKEM1024 and the standalone MLKEM1024 are compliant
    And X25519MLKEM768 and SecP256r1MLKEM768 are hybrid post-quantum, below the CNSA 2.0 level

  # @test:TestBuildKeepsPostQuantumParameterSetsApart
  Scenario: Two parameter sets of one family are two assets
    Given findings for ML-KEM-768 and ML-KEM-1024
    When the asset graph is built
    Then there are two nodes, so neither grade hides the other

  # @test:TestRustReadsThePostQuantumParameterSet
  Scenario: The detector reports the parameter set the source names
    Given Rust code naming MlKem768, MlKem1024 and MlDsa87
    When qryx scans it
    Then each is reported under its own parameter set
    And a crate path that names no size stays the bare family name

  # @test:TestTLSConfigFlagsATLS12MinimumAtLowerSeverity
  Scenario: A TLS 1.2 minimum allows a classical key exchange downgrade
    Given a Go tls.Config, an nginx ssl_protocols line and an Apache SSLProtocol line that keep TLS 1.2
    When qryx scans the configuration
    Then each is reported as TLS 1.2 at a severity below TLS 1.0 and 1.1
    And the reason says it allows a classical key exchange downgrade

  # @test:TestTLSConfigDisabledProtocolIsNotAFinding
  Scenario: A protocol the directive turns off is not a finding
    Given SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1, and ssl_protocols TLSv1.3
    When qryx scans the configuration
    Then nothing is reported
