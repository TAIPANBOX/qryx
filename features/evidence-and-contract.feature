Feature: A verified evidence document says only what was signed

  The signature of an evidence document covers the values qryx reads out of it.
  A reader of the file sees everything in it. The check therefore accepts only
  a document that holds those values and nothing else, and it has an exit status
  of its own for the case where nobody named the signer.

  @decided 2026-12-25: evidence is refused when it carries anything qryx did not
  write; a check with no signer named does not exit 0; agent-passport contract
  1.0 documents are read.

  Background:
    Given qryx has signed an evidence document

  # @test:TestVerifyEvidenceRefusesAnythingQryxDidNotWrite
  Scenario: A member qryx did not write is refused at any depth
    When a member is added, repeated or respelled in another case
    Then the check refuses the document

  # @test:TestVerifyEvidenceAcceptsDocumentsFromReleasedVersions
  Scenario: Documents from released versions still verify
    When the operator verifies a document written by qryx 1.0.0 to 1.2.2
    Then the check accepts it

  # @test:TestVerifyEvidenceAcceptsLineEndingDamageOnly
  Scenario: Line endings changed in transit do not refuse a document
    When the file has CRLF line endings or has lost its final newline
    Then the check accepts it

  # @test:TestVerifyEvidenceWithoutASignerHasItsOwnExitStatus
  Scenario: No signer named has its own exit status
    When the operator runs verify-evidence without a signer
    Then the command exits 4
    And a refused document exits 1

  # @test:TestContract10EventStreamIsRead
  Scenario: A contract 1.0 event stream is inventoried
    When qryx agents reads a chained agent-event v1.0 stream
    Then it reports the stream

  # @test:TestContract10PassportIsRead
  Scenario: A contract 1.0 passport is inventoried
    When qryx agents reads an agent-passport v1.0 document
    Then it reports the attestation the document declares

  # @test:TestContract10ClaimedSubjectIsRefused
  Scenario: A claimed subject is refused
    When an event names a claimed subject
    Then qryx agents takes no identity from it and counts it
    And the chain of the stream is still judged over every line

  # @test:TestUnsupportedContractVersionIsStillSkipped
  Scenario: An unsupported contract version is not read
    When a document names a version qryx does not support
    Then qryx agents reports nothing from it

  # @test:TestVerifyEvidenceRefusesARewrittenSignatureBlock
  Scenario: The signature block has one spelling
    When the algorithm name or the encoding of the signature block is rewritten
    Then the check refuses the document
    And the refusal carries none of the document's text

  # @test:TestClaimedPassportIsRefused
  Scenario: A passport with a claimed id is refused
    When a passport names a claimed subject as its id
    Then qryx agents reports nothing from it

  # @test:TestTrendRegressionGateRefusesAnEmptyTrail
  Scenario: A regression gate over an empty trail does not pass
    When trend runs with the regression gate on a missing or empty trail
    Then the command does not exit 0
