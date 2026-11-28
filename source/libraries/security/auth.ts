/*

    security/auth.ts
    Digest hashing, constant-time comparison & bearer verification

*/

import { createHash, timingSafeEqual } from "crypto";

// Hashing & constant-time auth

export function Sha256(Value: string): Buffer {
    return createHash("sha256").update(Value, "utf8").digest();
}

export function SafeEqual(A: Buffer, B: Buffer): boolean {
    const SameLength = A.length === B.length;
    // Compare B against itself when lengths differ so timingSafeEqual always runs
    const Match = timingSafeEqual(SameLength ? A : B, B);
    return Match && SameLength;
}

export function VerifyBearer(Req: Request, ExpectedHash: Buffer): boolean {
    const Auth = Req.headers.get("authorization");
    if (!Auth?.startsWith("Bearer ")) return false;

    const Token = Auth.slice(7).trim();
    return SafeEqual(Sha256(Token), ExpectedHash) && Token.length > 0;
}

// End
