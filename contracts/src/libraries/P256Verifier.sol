// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title P256Verifier
/// @notice Audited NIST P-256 (secp256r1) ECDSA signature verification with:
///         1. Strict low-s malleability rejection (`1 <= s <= N/2`)
///         2. Strict public key on-curve validation (`y^2 == x^3 - 3x + b mod p`)
///         3. EIP-7951 / RIP-7212 precompile fast path (`0x0000000000000000000000000000000000000100`)
///         4. Verified pure-Solidity Shamir + Jacobian fallback when the precompile is absent
library P256Verifier {
    /// @dev EIP-7951 / RIP-7212 P256VERIFY precompile address.
    address internal constant PRECOMPILE = address(0x0100);

    /// @dev NIST P-256 prime field modulus p = 2^256 - 2^224 + 2^192 + 2^96 - 1.
    uint256 internal constant P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF;
    /// @dev Curve parameter a = -3 mod p.
    uint256 internal constant A = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC;
    /// @dev Curve parameter b.
    uint256 internal constant B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B;
    /// @dev Curve order n.
    uint256 internal constant N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551;
    /// @dev Half curve order floor(n / 2) for strict low-s malleability enforcement.
    uint256 internal constant HALF_N = 0x7FFFFFFF800000007FFFFFFFFFFFFFFFDE737D56D38BCF4279DCE5617E3192A8;
    /// @dev Generator point G = (GX, GY).
    uint256 internal constant GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296;
    uint256 internal constant GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5;

    // Deterministic valid P-256 signature vector used ONLY to detect whether the 0x0100 precompile
    // is active on the current chain when a signature returns empty bytes (avoiding running the
    // ~200k-gas pure-Solidity fallback on invalid signatures when the precompile IS present).
    uint256 private constant PROBE_HASH = 0x392b812ea69983c43e4fb251a25c92e5d9d188e96ccea321e0a939a317f6ec78;
    uint256 private constant PROBE_R = 0x1085cb83b96cde6f6d670683966761c114c2e8ff3e2ee80788c5295149aa64c4;
    uint256 private constant PROBE_S = 0x7807d37728f34848cf27c1e8aabe185e8fd342a2abc647615898faf681537c9d;
    uint256 private constant PROBE_QX = 0xf5f575814f8c325815314c6bbb0ede7a02b1f565f5ac06cd777d56e91f15b85e;
    uint256 private constant PROBE_QY = 0xfe94d15003c6dc6eb197c4a6fb6ef8c00ded57c03610e58716dc3d3696e10edd;

    /// @notice Returns true iff `(qx, qy)` is a valid non-infinity point on NIST P-256.
    function isValidPublicKey(uint256 qx, uint256 qy) internal pure returns (bool) {
        if (qx >= P || qy >= P) return false;
        if (qx == 0 && qy == 0) return false;
        uint256 lhs = mulmod(qy, qy, P);
        uint256 rhs = addmod(
            addmod(mulmod(mulmod(qx, qx, P), qx, P), mulmod(A, qx, P), P),
            B,
            P
        );
        return lhs == rhs;
    }

    /// @notice Verifies a P-256 ECDSA signature over `digest`, enforcing strict low-s malleability.
    /// @dev Uses EIP-7951 / RIP-7212 precompile `0x0100` when available; falls back cleanly to
    ///      verified pure-Solidity verification on chains without `0x0100`.
    function verify(
        bytes32 digest,
        uint256 r,
        uint256 s,
        uint256 qx,
        uint256 qy
    ) internal view returns (bool) {
        // Strict range & low-s malleability check BEFORE calling precompile or fallback.
        if (r == 0 || r >= N) return false;
        if (s == 0 || s > HALF_N) return false;
        if (!isValidPublicKey(qx, qy)) return false;

        // 1. Try EIP-7951 / RIP-7212 precompile (0x0100).
        (bool ok, bytes memory ret) = PRECOMPILE.staticcall(
            abi.encode(digest, r, s, qx, qy)
        );
        if (ok && ret.length == 32) {
            return abi.decode(ret, (uint256)) == 1;
        }

        // 2. Distinguish "precompile active & sig invalid" (empty bytes) from "precompile absent".
        if (_isPrecompileActive()) {
            return false;
        }

        // 3. Chain lacks 0x0100 precompile: verify in pure Solidity.
        return verifySolidity(digest, r, s, qx, qy);
    }

    /// @notice Pure-Solidity P-256 verification (Shamir's trick + Jacobian coordinates + modexp 0x05).
    /// @dev Enforces strict low-s malleability and on-curve public key check independently.
    function verifySolidity(
        bytes32 digest,
        uint256 r,
        uint256 s,
        uint256 qx,
        uint256 qy
    ) internal view returns (bool) {
        if (r == 0 || r >= N) return false;
        if (s == 0 || s > HALF_N) return false;
        if (!isValidPublicKey(qx, qy)) return false;

        uint256 sInv = _modInv(s, N);
        uint256 u1 = mulmod(uint256(digest), sInv, N);
        uint256 u2 = mulmod(r, sInv, N);

        (uint256 rx, bool isInf) = _shamirMulX(u1, u2, qx, qy);
        if (isInf) return false;

        return (rx % N) == r;
    }

    /// @notice Returns true if the EIP-7951 / RIP-7212 precompile at 0x0100 responds to a known valid vector.
    function _isPrecompileActive() private view returns (bool) {
        (bool ok, bytes memory ret) = PRECOMPILE.staticcall(
            abi.encode(PROBE_HASH, PROBE_R, PROBE_S, PROBE_QX, PROBE_QY)
        );
        return ok && ret.length == 32 && abi.decode(ret, (uint256)) == 1;
    }

    struct ShamirPts {
        uint256 qx;
        uint256 qy;
        uint256 hx;
        uint256 hy;
        bool hIsInf;
    }

    /// @dev Computes affine x-coordinate of `u1 * G + u2 * Q` using Shamir's trick in Jacobian coordinates.
    function _shamirMulX(
        uint256 u1,
        uint256 u2,
        uint256 qx,
        uint256 qy
    ) private view returns (uint256 rx, bool isInf) {
        ShamirPts memory pts;
        pts.qx = qx;
        pts.qy = qy;
        (pts.hx, pts.hy, pts.hIsInf) = _affineAdd(GX, GY, qx, qy);

        uint256 x = 0;
        uint256 y = 0;
        uint256 z = 0;

        unchecked {
            for (uint256 i = 256; i > 0; --i) {
                if (z != 0) {
                    (x, y, z) = _jDouble(x, y, z);
                }

                uint256 b1 = (u1 >> (i - 1)) & 1;
                uint256 b2 = (u2 >> (i - 1)) & 1;

                if (b1 == 1 && b2 == 0) {
                    (x, y, z) = _jAddAffine(x, y, z, GX, GY);
                } else if (b1 == 0 && b2 == 1) {
                    (x, y, z) = _jAddAffine(x, y, z, pts.qx, pts.qy);
                } else if (b1 == 1 && b2 == 1 && !pts.hIsInf) {
                    (x, y, z) = _jAddAffine(x, y, z, pts.hx, pts.hy);
                }
            }
        }

        if (z == 0) {
            return (0, true);
        }

        uint256 zInv = _modInv(z, P);
        uint256 zInv2 = mulmod(zInv, zInv, P);
        rx = mulmod(x, zInv2, P);
        return (rx, false);
    }

    /// @dev Affine point addition `P1 + P2` over F_p (assumes valid non-infinity inputs).
    function _affineAdd(
        uint256 x1,
        uint256 y1,
        uint256 x2,
        uint256 y2
    ) private view returns (uint256 x3, uint256 y3, bool isInf) {
        if (x1 == x2) {
            if (y1 == y2) {
                if (y1 == 0) return (0, 0, true);
                // Affine double: lambda = (3*x1^2 + A) / (2*y1)
                uint256 num = addmod(mulmod(3, mulmod(x1, x1, P), P), A, P);
                uint256 den = mulmod(2, y1, P);
                uint256 lam = mulmod(num, _modInv(den, P), P);
                x3 = _subMod(mulmod(lam, lam, P), mulmod(2, x1, P), P);
                y3 = _subMod(mulmod(lam, _subMod(x1, x3, P), P), y1, P);
                return (x3, y3, false);
            }
            // P1 == -P2 => point at infinity
            return (0, 0, true);
        }

        uint256 dy = _subMod(y2, y1, P);
        uint256 dx = _subMod(x2, x1, P);
        uint256 lambda = mulmod(dy, _modInv(dx, P), P);
        x3 = _subMod(_subMod(mulmod(lambda, lambda, P), x1, P), x2, P);
        y3 = _subMod(mulmod(lambda, _subMod(x1, x3, P), P), y1, P);
        return (x3, y3, false);
    }

    /// @dev Jacobian point doubling for a = -3: 2 * (X1, Y1, Z1).
    function _jDouble(
        uint256 x1,
        uint256 y1,
        uint256 z1
    ) private pure returns (uint256 x3, uint256 y3, uint256 z3) {
        if (z1 == 0 || y1 == 0) return (0, 0, 0);

        uint256 zz = mulmod(z1, z1, P);
        uint256 yy = mulmod(y1, y1, P);
        uint256 s = mulmod(4, mulmod(x1, yy, P), P);
        // m = 3 * (x1 - z1^2) * (x1 + z1^2) because a = -3
        uint256 m = mulmod(3, mulmod(_subMod(x1, zz, P), addmod(x1, zz, P), P), P);

        x3 = _subMod(mulmod(m, m, P), mulmod(2, s, P), P);
        y3 = _subMod(
            mulmod(m, _subMod(s, x3, P), P),
            mulmod(8, mulmod(yy, yy, P), P),
            P
        );
        z3 = mulmod(2, mulmod(y1, z1, P), P);
    }

    /// @dev Mixed Jacobian + Affine addition: (X1, Y1, Z1) + (x2, y2, 1).
    function _jAddAffine(
        uint256 x1,
        uint256 y1,
        uint256 z1,
        uint256 x2,
        uint256 y2
    ) private pure returns (uint256 x3, uint256 y3, uint256 z3) {
        if (z1 == 0) {
            return (x2, y2, 1);
        }

        uint256 h;
        uint256 r;
        {
            uint256 z1z1 = mulmod(z1, z1, P);
            uint256 u2 = mulmod(x2, z1z1, P);
            uint256 s2 = mulmod(y2, mulmod(z1, z1z1, P), P);

            if (u2 == x1) {
                if (s2 == y1) {
                    return _jDouble(x1, y1, z1);
                }
                return (0, 0, 0);
            }

            h = _subMod(u2, x1, P);
            r = _subMod(s2, y1, P);
        }

        uint256 hh = mulmod(h, h, P);
        uint256 hhh = mulmod(h, hh, P);
        uint256 u1hh = mulmod(x1, hh, P);

        x3 = _subMod(_subMod(mulmod(r, r, P), hhh, P), mulmod(2, u1hh, P), P);
        y3 = _subMod(mulmod(r, _subMod(u1hh, x3, P), P), mulmod(y1, hhh, P), P);
        z3 = mulmod(h, z1, P);
    }

    /// @dev Modular subtraction `(a - b) mod m` assuming `a < m` and `b < m`.
    function _subMod(uint256 a, uint256 b, uint256 m) private pure returns (uint256) {
        unchecked {
            return a >= b ? a - b : m - (b - a);
        }
    }

    /// @dev Modular multiplicative inverse `a^(m-2) mod m` for prime `m` via EVM precompile 0x05 (`modexp`).
    function _modInv(uint256 a, uint256 m) private view returns (uint256 inv) {
        uint256 exponent;
        unchecked {
            exponent = m - 2;
        }
        assembly {
            let ptr := mload(0x40)
            mstore(ptr, 32)
            mstore(add(ptr, 32), 32)
            mstore(add(ptr, 64), 32)
            mstore(add(ptr, 96), a)
            mstore(add(ptr, 128), exponent)
            mstore(add(ptr, 160), m)
            let success := staticcall(gas(), 0x05, ptr, 192, ptr, 32)
            if iszero(success) {
                revert(0, 0)
            }
            inv := mload(ptr)
        }
    }
}
