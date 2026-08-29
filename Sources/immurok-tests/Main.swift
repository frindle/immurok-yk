import Foundation

@main struct Main {
    static func main() async {
        print("== HostFlowTests ==")
        let hostFlowTests = HostFlowTests()
        await runTest("correctAssertionApproves") { try await hostFlowTests.correctAssertionApproves() }
        await runTest("rawSignatureEncodingAlsoAccepted") { try await hostFlowTests.rawSignatureEncodingAlsoAccepted() }
        await runTest("replayedAssertionRejected") { try await hostFlowTests.replayedAssertionRejected() }
        await runTest("expiredChallengeRejected") { try await hostFlowTests.expiredChallengeRejected() }
        await runTest("wrongKeyRejected") { try await hostFlowTests.wrongKeyRejected() }
        await runTest("malformedSignatureRejected") { try await hostFlowTests.malformedSignatureRejected() }
        await runTest("assertionForDifferentPendingActionRejected") { try await hostFlowTests.assertionForDifferentPendingActionRejected() }
        await runTest("assertionForSameActionDifferentChallengeRejected") { try await hostFlowTests.assertionForSameActionDifferentChallengeRejected() }
        await runTest("attemptCapBurnsChallenge") { try await hostFlowTests.attemptCapBurnsChallenge() }
        await runTest("unenrollBurnsPendingChallenges") { try await hostFlowTests.unenrollBurnsPendingChallenges() }
        await runTest("issueForUnknownKeyThrows") { hostFlowTests.issueForUnknownKeyThrows() }
        await runTest("enrollRejectsGarbagePublicKey") { hostFlowTests.enrollRejectsGarbagePublicKey() }
        await runTest("statelessVerify") { try await hostFlowTests.statelessVerify() }
        await runTest("snapshotRoundTripPreservesReplayProtection") { try await hostFlowTests.snapshotRoundTripPreservesReplayProtection() }

        print("== CrossImplementationVectorTests ==")
        let crossImplementationVectorTests = CrossImplementationVectorTests()
        await runTest("messageConstructionMatchesIndependentImplementation") { crossImplementationVectorTests.messageConstructionMatchesIndependentImplementation() }
        await runTest("openSSLSignatureVerifiesViaStatelessAPI") { crossImplementationVectorTests.openSSLSignatureVerifiesViaStatelessAPI() }
        await runTest("openSSLSignatureVerifiesThroughFullHostPath") { try crossImplementationVectorTests.openSSLSignatureVerifiesThroughFullHostPath() }
        await runTest("vectorRejectedForDifferentAction") { try crossImplementationVectorTests.vectorRejectedForDifferentAction() }
        await runTest("vectorRejectedForDifferentNonce") { crossImplementationVectorTests.vectorRejectedForDifferentNonce() }
        await runTest("tamperedSignatureRejected") { crossImplementationVectorTests.tamperedSignatureRejected() }
        await runTest("domainSeparation") { crossImplementationVectorTests.domainSeparation() }
        await runTest("publicKeyExtractionFromCertificateDER") { try crossImplementationVectorTests.publicKeyExtractionFromCertificateDER() }
        await runTest("pEMDecoding") { crossImplementationVectorTests.pEMDecoding() }

        print("== PIVProtocolTests ==")
        let pIVProtocolTests = PIVProtocolTests()
        await runTest("tLVEncodeShortForm") { pIVProtocolTests.tLVEncodeShortForm() }
        await runTest("tLVEncodeLongForm") { pIVProtocolTests.tLVEncodeLongForm() }
        await runTest("tLVEncodeTwoByteTag") { pIVProtocolTests.tLVEncodeTwoByteTag() }
        await runTest("tLVParseRoundTrip") { try pIVProtocolTests.tLVParseRoundTrip() }
        await runTest("tLVParseTruncatedThrows") { pIVProtocolTests.tLVParseTruncatedThrows() }
        await runTest("selectAPDU") { pIVProtocolTests.selectAPDU() }
        await runTest("verifyPINAPDU") { try pIVProtocolTests.verifyPINAPDU() }
        await runTest("generalAuthenticateAPDU") { try pIVProtocolTests.generalAuthenticateAPDU() }
        await runTest("generalAuthenticateRejectsNonDigestInput") { pIVProtocolTests.generalAuthenticateRejectsNonDigestInput() }
        await runTest("parseGeneralAuthenticateResponse") { try pIVProtocolTests.parseGeneralAuthenticateResponse() }
        await runTest("parseGeneralAuthenticateResponseLongForm") { try pIVProtocolTests.parseGeneralAuthenticateResponseLongForm() }
        await runTest("parseGeneralAuthenticateResponseRejectsWrongShape") { pIVProtocolTests.parseGeneralAuthenticateResponseRejectsWrongShape() }
        await runTest("certificateObjectTags") { try pIVProtocolTests.certificateObjectTags() }
        await runTest("getCertificateAPDU") { try pIVProtocolTests.getCertificateAPDU() }
        await runTest("parseCertificateObject") { try pIVProtocolTests.parseCertificateObject() }
        await runTest("parseCertificateObjectRejectsCompressed") { pIVProtocolTests.parseCertificateObjectRejectsCompressed() }
        await runTest("attestAPDU") { pIVProtocolTests.attestAPDU() }
        await runTest("getResponseAPDU") { pIVProtocolTests.getResponseAPDU() }
        await runTest("statusWordDescriptions") { pIVProtocolTests.statusWordDescriptions() }

        print("== PIVAttestationTests ==")
        let pIVAttestationTests = PIVAttestationTests()
        await runTest("serialDecodesFromDERInteger") { try pIVAttestationTests.serialDecodesFromDERInteger() }
        await runTest("serialDropsLeadingZeroPad") { try pIVAttestationTests.serialDropsLeadingZeroPad() }
        await runTest("serialRejectsMalformedEncodings") { pIVAttestationTests.serialRejectsMalformedEncodings() }
        await runTest("serialRejectsOversizedValue") { pIVAttestationTests.serialRejectsOversizedValue() }
        await runTest("serialRejectsLongFormLength") { pIVAttestationTests.serialRejectsLongFormLength() }
        await runTest("serialRejectsTrailingBytes") { pIVAttestationTests.serialRejectsTrailingBytes() }
        await runTest("serialRejectsNegativeInteger") { pIVAttestationTests.serialRejectsNegativeInteger() }
        await runTest("serialRejectsNonMinimalEncoding") { pIVAttestationTests.serialRejectsNonMinimalEncoding() }
        await runTest("policyEncodingsMatchYubicoValues") { pIVAttestationTests.policyEncodingsMatchYubicoValues() }
        await runTest("unknownPolicyByteIsNotCoerced") { pIVAttestationTests.unknownPolicyByteIsNotCoerced() }
        await runTest("requireTouchAlwaysRejectsCachedAndNever") { pIVAttestationTests.requireTouchAlwaysRejectsCachedAndNever() }
        await runTest("requireTouchAlwaysAcceptsAlways") { try pIVAttestationTests.requireTouchAlwaysAcceptsAlways() }
        await runTest("requirePINRejectsNeverOnly") { pIVAttestationTests.requirePINRejectsNeverOnly() }
        await runTest("requirePINAcceptsOnceAndAlways") { try pIVAttestationTests.requirePINAcceptsOnceAndAlways() }

        summarize()
    }
}
