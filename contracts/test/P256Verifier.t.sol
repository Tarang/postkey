// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {TestBase} from "./TestBase.sol";
import {P256Verifier} from "../src/libraries/P256Verifier.sol";

/// @notice External harness exposing internal P256Verifier functions for direct testing.
contract P256Harness {
    function verify(
        bytes32 digest,
        uint256 r,
        uint256 s,
        uint256 qx,
        uint256 qy
    ) external view returns (bool) {
        return P256Verifier.verify(digest, r, s, qx, qy);
    }

    function verifySolidity(
        bytes32 digest,
        uint256 r,
        uint256 s,
        uint256 qx,
        uint256 qy
    ) external view returns (bool) {
        return P256Verifier.verifySolidity(digest, r, s, qx, qy);
    }

    function isValidPublicKey(uint256 qx, uint256 qy) external pure returns (bool) {
        return P256Verifier.isValidPublicKey(qx, qy);
    }
}

contract P256VerifierTest is TestBase {
    P256Harness internal harness;

    uint256 internal constant PRIV_KEY_1 = 0x11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff;
    uint256 internal constant PRIV_KEY_2 = 0xabcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789;

    function setUp() public {
        harness = new P256Harness();
    }

    function _normalizeLowS(uint256 s) internal pure returns (uint256) {
        return s > P256Verifier.HALF_N ? P256Verifier.N - s : s;
    }

    function test_ValidSignature_BothPaths() public view {
        (uint256 qx, uint256 qy) = vm.publicKeyP256(PRIV_KEY_1);
        bytes32 digest = sha256("postkey p256 valid signature vector");
        (bytes32 rRaw, bytes32 sRaw) = vm.signP256(PRIV_KEY_1, digest);
        uint256 r = uint256(rRaw);
        uint256 s = _normalizeLowS(uint256(sRaw));

        assertTrue(harness.isValidPublicKey(qx, qy), "pubkey must be on curve");
        assertTrue(harness.verify(digest, r, s, qx, qy), "verify() must accept valid low-s sig");
        assertTrue(harness.verifySolidity(digest, r, s, qx, qy), "verifySolidity() must accept valid low-s sig");
    }

    function test_RejectsHighSMalleability_BothPaths() public view {
        (uint256 qx, uint256 qy) = vm.publicKeyP256(PRIV_KEY_1);
        bytes32 digest = sha256("postkey p256 malleability test");
        (bytes32 rRaw, bytes32 sRaw) = vm.signP256(PRIV_KEY_1, digest);
        uint256 r = uint256(rRaw);
        uint256 lowS = _normalizeLowS(uint256(sRaw));
        uint256 highS = P256Verifier.N - lowS;

        assertTrue(highS > P256Verifier.HALF_N, "highS must exceed HALF_N");
        assertTrue(harness.verify(digest, r, lowS, qx, qy), "lowS valid");
        assertFalse(harness.verify(digest, r, highS, qx, qy), "verify() must reject high-s");
        assertFalse(harness.verifySolidity(digest, r, highS, qx, qy), "verifySolidity() must reject high-s");
    }

    function test_RejectsInvalidBoundsAndKeys() public view {
        (uint256 qx, uint256 qy) = vm.publicKeyP256(PRIV_KEY_1);
        bytes32 digest = sha256("bounds test");
        (bytes32 rRaw, bytes32 sRaw) = vm.signP256(PRIV_KEY_1, digest);
        uint256 r = uint256(rRaw);
        uint256 s = _normalizeLowS(uint256(sRaw));

        // Zero and out-of-range r/s
        assertFalse(harness.verify(digest, 0, s, qx, qy), "r == 0");
        assertFalse(harness.verify(digest, P256Verifier.N, s, qx, qy), "r == N");
        assertFalse(harness.verify(digest, r, 0, qx, qy), "s == 0");
        assertFalse(harness.verify(digest, r, P256Verifier.HALF_N + 1, qx, qy), "s == HALF_N + 1");
        assertFalse(harness.verify(digest, r, P256Verifier.N, qx, qy), "s == N");

        // Off-curve and out-of-field public keys
        assertFalse(harness.isValidPublicKey(0, 0), "(0,0) invalid");
        assertFalse(harness.isValidPublicKey(qx, (qy + 1) % P256Verifier.P), "off-curve invalid");
        assertFalse(harness.isValidPublicKey(P256Verifier.P, qy), "qx == P invalid");
        assertFalse(harness.isValidPublicKey(qx, P256Verifier.P), "qy == P invalid");

        assertFalse(harness.verify(digest, r, s, 0, 0), "verify rejects (0,0)");
        assertFalse(harness.verify(digest, r, s, qx, (qy + 1) % P256Verifier.P), "verify rejects off-curve");

        // Wrong digest & wrong public key
        bytes32 wrongDigest = bytes32(uint256(digest) ^ 1);
        assertFalse(harness.verify(wrongDigest, r, s, qx, qy), "wrong digest");
        assertFalse(harness.verifySolidity(wrongDigest, r, s, qx, qy), "wrong digest solidity");

        (uint256 qx2, uint256 qy2) = vm.publicKeyP256(PRIV_KEY_2);
        assertFalse(harness.verify(digest, r, s, qx2, qy2), "wrong pubkey");
        assertFalse(harness.verifySolidity(digest, r, s, qx2, qy2), "wrong pubkey solidity");
    }

    function test_EdgeCasePublicKeys_GeneratorAndNegGenerator() public view {
        // d = 1 => Q == G (tests G + Q == 2G doubling branch in Shamir precompute)
        (uint256 gx, uint256 gy) = vm.publicKeyP256(1);
        assertEq(gx, P256Verifier.GX);
        assertEq(gy, P256Verifier.GY);

        bytes32 d1 = sha256("edge Q == G");
        (bytes32 r1, bytes32 s1) = vm.signP256(1, d1);
        uint256 s1Low = _normalizeLowS(uint256(s1));
        assertTrue(harness.verify(d1, uint256(r1), s1Low, gx, gy), "Q==G verify");
        assertTrue(harness.verifySolidity(d1, uint256(r1), s1Low, gx, gy), "Q==G verifySolidity");

        // d = N - 1 => Q == -G (tests G + Q == O infinity branch in Shamir precompute)
        uint256 negOneKey = P256Verifier.N - 1;
        (uint256 ngx, uint256 ngy) = vm.publicKeyP256(negOneKey);
        bytes32 d2 = sha256("edge Q == -G");
        (bytes32 r2, bytes32 s2) = vm.signP256(negOneKey, d2);
        uint256 s2Low = _normalizeLowS(uint256(s2));
        assertTrue(harness.verify(d2, uint256(r2), s2Low, ngx, ngy), "Q==-G verify");
        assertTrue(harness.verifySolidity(d2, uint256(r2), s2Low, ngx, ngy), "Q==-G verifySolidity");
    }

    function testFuzz_P256VerifyMatchesSolidityAndRejectsHighS(
        uint256 rawKey,
        bytes32 digest
    ) public view {
        uint256 privKey = bound(rawKey, 1, P256Verifier.N - 1);
        (uint256 qx, uint256 qy) = vm.publicKeyP256(privKey);
        (bytes32 rRaw, bytes32 sRaw) = vm.signP256(privKey, digest);
        uint256 r = uint256(rRaw);
        uint256 lowS = _normalizeLowS(uint256(sRaw));
        uint256 highS = P256Verifier.N - lowS;

        assertTrue(harness.verify(digest, r, lowS, qx, qy), "fuzz verify valid");
        assertTrue(harness.verifySolidity(digest, r, lowS, qx, qy), "fuzz verifySolidity valid");
        assertFalse(harness.verify(digest, r, highS, qx, qy), "fuzz verify rejects highS");
        assertFalse(harness.verifySolidity(digest, r, highS, qx, qy), "fuzz verifySolidity rejects highS");
    }
}
