Feature: Go source that uses the standard library's post-quantum packages is inventoried

  Go's standard library ships ML-KEM (crypto/mlkem), ML-DSA (crypto/mldsa),
  HPKE with hybrid KEMs (crypto/hpke) and SHA-3 (crypto/sha3). The Go source
  detector read crypto imports from a table that stopped at crypto/ecdh, so a
  service signing with ML-DSA-65 through the standard library was reported as
  holding no post-quantum key at all, and every report built on that inventory
  under-counted the post-quantum half of the estate.

  @decided 2026-12-07: the Go source detector reports the standard library's
  post-quantum packages by parameter set, names the hybrid HPKE KEMs as the TLS
  probe names the same pairing, and reports nothing for HPKE selectors that are
  not key encapsulation.

  # @test:TestGoASTReportsStdlibMLDSAByParameterSet
  Scenario: A service that signs with ML-DSA through the standard library
    Given Go source that calls mldsa.GenerateKey(mldsa.MLDSA65()) and mldsa.NewPublicKey(mldsa.MLDSA87(), ...)
    When the source is scanned
    Then ML-DSA-65 and ML-DSA-87 are reported
    And no sizeless ML-DSA is reported beside them

  # @test:TestGoASTReportsStdlibMLKEMByParameterSet
  Scenario: A service that encapsulates with ML-KEM through the standard library
    Given Go source that calls mlkem.GenerateKey768 and mlkem.NewEncapsulationKey1024
    When the source is scanned
    Then ML-KEM-768 and ML-KEM-1024 are reported
    And a file that only names a constant is still reported once as ML-KEM

  # @test:TestGoASTReportsHPKEKeyEncapsulation
  Scenario: HPKE is reported by the KEM that protects the key
    Given Go source that builds hpke.MLKEM768X25519, MLKEM768P256, MLKEM1024P384, MLKEM768 and DHKEM
    When the source is scanned
    Then the hybrids are reported as X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024
    And DHKEM is reported as classical ECDH
    And Seal, the KDF and the AEAD are not findings

  # @test:TestGoASTReportsSHA3BySize
  Scenario: SHA-3 is reported by its size
    Given Go source that calls sha3.Sum256, sha3.New384 and sha3.SumSHAKE256
    When the source is scanned
    Then SHA3-256, SHA3-384 and SHAKE256 are reported

  # @test:TestGoASTReadsMLDSASizeConstantsAsTheParameterSet
  Scenario: ML-DSA size constants name the parameter set
    Given Go source that uses mldsa.MLDSA87SignatureSize, mldsa.MLDSA65PublicKeySize and mldsa.MLDSA44()
    When the source is scanned
    Then ML-DSA-87, ML-DSA-65 and ML-DSA-44 are reported
    And no sizeless ML-DSA is reported
